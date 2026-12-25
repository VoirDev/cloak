import { logHead } from '@voirdev/cloak-crypto';

import type { ServedEnd, ServedWrite } from '../api/shapes.ts';
import type { SectionRefusal } from '../errors/CloakSectionError.ts';
import { askForNode } from '../nodes/askForNode.ts';
import { judgeEnds } from '../nodes/judgeEnds.ts';
import type { NodeEnd } from '../nodes/NodeEnd.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { OpenVault } from '../vaults/OpenVault.ts';
import {
  describeWrite,
  missingSection,
  openSection,
  refusedSection,
  type DecryptedSection,
} from './DecryptedSection.ts';
import { judgeWrites, recordsOf } from './judgeWrites.ts';
import {
  placeKey,
  placeOf,
  readMarks,
  type SectionPlace,
  type StoredMark,
} from './sectionMarks.ts';
import { askForSections } from './storedSections.ts';

/** How often a section is read over because the log or another session moved meanwhile. */
const READS = 3;

/** Refusals that something written while reading explains (`PROTOCOL.md` §8.4). */
const RACED: ReadonlySet<SectionRefusal> = new Set(['not_in_checkpoint', 'rollback', 'fork']);

/** What a request served of a vault, not judged. */
export interface Served {
  /** Latest writes, one per section. */
  readonly writes: readonly ServedWrite[];
  /** Ends of nodes, one per node. */
  readonly ended: readonly ServedEnd[];
}

/** How {@link readServed} reads. */
export interface ServedOptions {
  /** The nodes that were asked for; all of the vault by default. */
  readonly nodeIds?: readonly string[] | undefined;
  /**
   * Whether the answer had to bring a section this device has seen and that is not deleted, or say
   * how its node ended.
   */
  readonly isExpected: (place: SectionPlace, mark: StoredMark) => boolean;
  /** As for {@link judgeWrites}. */
  readonly stoodAt?: ((write: ServedWrite) => number | undefined) | undefined;
}

/** What was served, checked. */
export interface CheckedSections {
  /** The vault, its log no older than what was served. */
  readonly vault: OpenVault;
  /** Every section, also refused, deleted and missing ones, by node and name. */
  readonly sections: readonly DecryptedSection[];
  /** How nodes ended. */
  readonly ended: ReadonlyMap<string, NodeEnd>;
  /** The latest writes as judged, by {@link placeKey}, and whether each stands. */
  readonly judged: ReadonlyMap<string, { readonly write: ServedWrite; readonly stands: boolean }>;
}

/**
 * Judges and opens what a request served of a vault, and says what is missing from it (`PROTOCOL.md`
 * §8.4). A section that something moved meanwhile refused, or that is missing, is read once more
 * after the log, and only the last verdict counts.
 *
 * @param context The session.
 * @param opened The vault.
 * @param served What was served.
 * @param options What it was to bring.
 * @returns The sections.
 */
export async function readServed(
  context: SessionContext,
  opened: OpenVault,
  served: Served,
  { nodeIds, isExpected, stoodAt }: ServedOptions,
): Promise<CheckedSections> {
  let vault = opened;
  let writes = new Map(served.writes.map((write) => [placeKey(write), write]));
  let ends = new Map(served.ended.map((end) => [end.nodeId, end]));
  /** Sections whose first verdict was not taken. */
  let again = new Set<string>();
  const ended = new Map<string, NodeEnd>();
  const refusals = new Map<string, SectionRefusal>();
  const missing = new Set<string>();
  const judged = new Map<string, ServedWrite>();

  for (let attempt = 1; ; attempt += 1) {
    vault = await caughtUp(context, vault, writes.values(), ends.values());
    for (const [nodeId, end] of await judgeEnds(context, vault, [...ends.values()]))
      ended.set(nodeId, end);
    const toJudge = [...writes.values()].filter(({ nodeId }) => !ended.has(nodeId));
    const judgements = await judgeWrites(context, vault, toJudge, stoodAt);
    const isFirst = attempt === 1;
    const suspects = new Set<string>();
    for (const [index, write] of toJudge.entries()) {
      const key = placeKey(write);
      const { refusal, byMark } = judgements[index] ?? { byMark: false };
      judged.set(key, write);
      refusals.delete(key);
      if (refusal === undefined) continue;
      refusals.set(key, refusal);
      if (byMark || (isFirst && RACED.has(refusal))) suspects.add(key);
    }

    missing.clear();
    const { sections: marks } = await readMarks(recordsOf(context, vault), vault.state, nodeIds);
    for (const [key, mark] of marks) {
      const place = placeOf(key);
      const isAsked = nodeIds === undefined || nodeIds.includes(place.nodeId);
      if (!isAsked || !mark.isLive || judged.has(key) || ended.has(place.nodeId)) continue;
      if (isFirst ? isExpected(place, mark) : again.has(key)) missing.add(key);
    }
    if (isFirst) for (const key of missing) suspects.add(key);
    const refusedEnds = [...ends.keys()].filter((nodeId) => !ended.has(nodeId));
    if (attempt === READS || (suspects.size === 0 && (!isFirst || refusedEnds.length === 0))) {
      // A deletion that does not stand is the server's word, like a removal nobody signed.
      for (const nodeId of refusedEnds)
        if (![...missing].some((key) => placeOf(key).nodeId === nodeId))
          ended.set(nodeId, { by: 'service', at: new Date(ends.get(nodeId)?.endedAt ?? 0) });
      break;
    }

    again = suspects;
    vault = await context.book.open(vault.id);
    const now = await askAgain(context, vault.id, suspects, isFirst ? refusedEnds : []);
    writes = new Map(now.writes.map((write) => [placeKey(write), write]));
    ends = new Map(now.ended.map((end) => [end.nodeId, end]));
    for (const key of suspects) judged.delete(key);
  }

  const sections: DecryptedSection[] = [];
  for (const [key, write] of judged) {
    if (ended.has(write.nodeId)) continue;
    const refusal = refusals.get(key);
    sections.push(
      refusal === undefined
        ? await openSection(context, vault, write)
        : refusedSection(describeWrite(write, new Date(write.writtenAt), context.keyring), refusal),
    );
  }
  for (const key of missing) sections.push(missingSection(vault.id, placeOf(key)));
  return {
    vault,
    sections: sections.sort((one, other) => (keyOf(one) < keyOf(other) ? -1 : 1)),
    ended,
    judged: new Map(
      [...judged]
        .filter(([, { nodeId }]) => !ended.has(nodeId))
        .map(([key, write]) => [key, { write, stands: !refusals.has(key) }]),
    ),
  };
}

/** The vault with a log that reaches the heads that were cited. */
async function caughtUp(
  { book }: SessionContext,
  vault: OpenVault,
  writes: Iterable<ServedWrite>,
  ends: Iterable<ServedEnd>,
): Promise<OpenVault> {
  const { seq } = logHead(vault.state);
  const isBehind =
    [...writes].some(({ logSeq }) => logSeq > seq) ||
    [...ends].some(({ deletion }) => (deletion?.logSeq ?? 0) > seq);
  return isBehind ? book.open(vault.id) : vault;
}

/**
 * Asks once more for sections and for the ends of nodes: first whether they are there at all, then for
 * the nodes that are.
 */
async function askAgain(
  context: SessionContext,
  vaultId: string,
  keys: ReadonlySet<string>,
  endedNodeIds: readonly string[],
): Promise<Served> {
  const stored = await askForSections(context, vaultId, [...keys].map(placeOf));
  const found = [...stored.writes.values()].map(({ nodeId }) => nodeId);
  const writes: ServedWrite[] = [];
  const ended = new Map(stored.ended);
  for (const nodeId of new Set([...found, ...endedNodeIds])) {
    const node = await askForNode(context, { vaultId, nodeId });
    if (node?.end !== undefined) ended.set(nodeId, node.end);
    writes.push(...(node?.writes ?? []).filter((write) => keys.has(placeKey(write))));
  }
  return { writes, ended: [...ended.values()] };
}

/** Where a section stands in a listing. */
function keyOf({ address, name }: DecryptedSection): string {
  return placeKey({ nodeId: address.nodeId, sectionName: name });
}
