import { equalBytes, logHead } from '@voirdev/cloak-crypto';

import type { ServedWrite } from '../api/shapes.ts';
import type { NodeAddress } from '../nodes/NodeAddress.ts';
import type { NodeEnd } from '../nodes/NodeEnd.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { RecordStore } from '../storage/sessionRecords.ts';
import type { OpenVault } from '../vaults/OpenVault.ts';
import { requireAcceptedBefore } from '../vaults/requirements.ts';
import type { DecryptedSection } from './DecryptedSection.ts';
import { recordsOf } from './judgeWrites.ts';
import { BUCKETS, keptSectionsRecord, type KeptSections, type KeptWrite } from './keptSections.ts';
import { readFeed } from './readFeed.ts';
import { readServed } from './readServed.ts';
import { placeKey } from './sectionMarks.ts';

/** How far a bucket nothing changed in may fall behind before it is written again: one page. */
const LAG = 100;

/** Every section of a vault. */
export interface VaultContents {
  /** The sections by node and name: live ones, refused ones and those the server hides. */
  readonly sections: readonly DecryptedSection[];
  /** Records this device had in its last read of the vault, and that ended since. */
  readonly ended: readonly EndedNode[];
  /** The change number they cover, for `changes`. */
  readonly lastChangeSeq: number;
}

/** A record that ended. */
export interface EndedNode {
  /** Where it was. */
  readonly address: NodeAddress;
  /** How it ended. */
  readonly ended: NodeEnd;
}

/** What changed in a vault. */
export interface SectionChanges {
  /** Sections with a new latest write by node and name, deleted and missing ones too. */
  readonly sections: readonly DecryptedSection[];
  /** Records that ended. */
  readonly ended: readonly EndedNode[];
  /** The change number they cover, to pass to the next call. */
  readonly lastChangeSeq: number;
}

/**
 * Reads what changed in a vault since a change number.
 *
 * @param context The session.
 * @param vaultId The vault.
 * @param afterChange The change number; 0 for everything.
 * @returns The changes, checked.
 */
export async function readChanges(
  context: SessionContext,
  vaultId: string,
  afterChange: number,
): Promise<SectionChanges> {
  const opened = await context.book.open(vaultId);
  requireAcceptedBefore(opened);
  const { through, ...served } = await readFeed(context, vaultId, afterChange);
  const { sections, ended } = await readServed(context, opened, served, {
    isExpected: (_, { changeSeq }) => changeSeq > afterChange,
  });
  return {
    sections,
    ended: endedNodes(vaultId, ended),
    lastChangeSeq: through,
  };
}

/**
 * Reads every section of a vault. What this device read before it keeps, sealed, and asks only for
 * what changed since (`PROTOCOL.md` §15).
 *
 * @param context The session.
 * @param vaultId The vault.
 * @returns The sections, checked.
 */
export async function readVault(context: SessionContext, vaultId: string): Promise<VaultContents> {
  const { book, local, unaccepted } = context;
  const readKept = (store: Pick<RecordStore, 'read'>): Promise<(KeptSections | undefined)[]> =>
    Promise.all(BUCKETS.map((bucket) => store.read(keptSectionsRecord(vaultId, bucket))));
  // Before the log, so it is no older than what another tab kept by it.
  const onDevice = await readKept(local);
  const opened = await book.open(vaultId);
  requireAcceptedBefore(opened);
  const buckets = opened.accepted ? onDevice : await readKept(unaccepted);
  const start = Math.min(...buckets.map((bucket) => bucket?.through ?? 0));
  const { writes, ended, through } = await readFeed(context, vaultId, start);

  const kept = new Map<string, KeptWrite>(buckets.flatMap((bucket) => [...(bucket?.writes ?? [])]));
  for (const write of writes) {
    const before = kept.get(placeKey(write))?.write;
    // A bucket may be further than the feed's start, and its write of the same change is judged.
    if (before === undefined || !isSameWrite(before, write)) kept.set(placeKey(write), { write });
  }
  const read = await readServed(
    context,
    opened,
    { writes: [...kept.values()].map(({ write }) => write), ended },
    {
      isExpected: () => true,
      stoodAt: (write) => {
        const entry = kept.get(placeKey(write));
        return entry?.write === write ? entry.stoodAt : undefined;
      },
    },
  );
  const { seq } = logHead(read.vault.state);
  const judged = new Map<string, KeptWrite>();
  for (const [key, { write, stands }] of read.judged) {
    const before = kept.get(key);
    const isKnown = before?.write === write && before.stoodAt !== undefined;
    const isSettled = !read.vault.state.checkpoints.some(
      (made) => made.seq > (before?.stoodAt ?? 0),
    );
    if (!stands) judged.set(key, { write });
    else if (isKnown && isSettled) judged.set(key, before);
    else if (!write.deleted) judged.set(key, { write, stoodAt: seq });
  }
  await keep(context, read.vault, buckets, judged, through);
  const before = new Set(
    buckets
      .flatMap((bucket) => [...(bucket?.writes.values() ?? [])])
      .map(({ write }) => write.nodeId),
  );
  return {
    sections: read.sections.filter(({ status }) => status !== 'deleted'),
    ended: endedNodes(vaultId, read.ended).filter(({ address }) => before.has(address.nodeId)),
    lastChangeSeq: through,
  };
}

/** Ends of a vault's nodes as the application gets them. */
function endedNodes(vaultId: string, ended: ReadonlyMap<string, NodeEnd>): readonly EndedNode[] {
  return [...ended].map(([nodeId, end]) => ({ address: { vaultId, nodeId }, ended: end }));
}

/** Keeps what was read, but for buckets another session took further meanwhile. */
async function keep(
  context: SessionContext,
  vault: OpenVault,
  before: readonly (KeptSections | undefined)[],
  judged: ReadonlyMap<string, KeptWrite>,
  through: number,
): Promise<void> {
  const changed = BUCKETS.flatMap((bucket, index) => {
    const kept = before[index];
    const writes = new Map([...judged].filter(([key]) => key.startsWith(bucket)));
    const isSame =
      kept !== undefined &&
      through - kept.through <= LAG &&
      kept.writes.size === writes.size &&
      [...writes].every(([key, entry]) => kept.writes.get(key) === entry);
    return isSame ? [] : [{ record: keptSectionsRecord(vault.id, bucket), writes }];
  });
  if (changed.length === 0) return;
  await recordsOf(context, vault).change(async (records) => {
    for (const { record, writes } of changed) {
      const now = await records.get(record);
      if ((now?.through ?? 0) <= through) await records.set(record, { through, writes });
    }
  });
}

/** Whether two served writes are the same change. */
function isSameWrite(one: ServedWrite, other: ServedWrite): boolean {
  return (
    one.changeSeq === other.changeSeq &&
    equalBytes(one.writeHash, other.writeHash) &&
    equalBytes(one.signature, other.signature)
  );
}
