import { sectionPage, type ServedEnd, type ServedWrite } from '../api/shapes.ts';
import { answer } from '../api/transport.ts';
import type { SessionContext } from '../SessionContext.ts';
import { FeedRead } from './FeedRead.ts';
import { placeKey } from './sectionMarks.ts';

/** Most sections one page brings. */
const PAGE = 100;

/** What a read of a vault's change feed gave. */
export interface FeedChanges {
  /** Latest writes made after the start, by change number, none of a node that ended. */
  readonly writes: readonly ServedWrite[];
  /** The nodes that ended after the start. */
  readonly ended: readonly ServedEnd[];
  /** The change number the read covers. */
  readonly through: number;
}

/**
 * Reads a vault's change feed to its end (`PROTOCOL.md` §12.5). Nothing in it is judged yet.
 *
 * @param context The session.
 * @param vaultId The vault.
 * @param afterChange The change number to start after; 0 for everything.
 * @returns What changed.
 */
export async function readFeed(
  { api, server }: SessionContext,
  vaultId: string,
  afterChange: number,
): Promise<FeedChanges> {
  const limits = await server.limits();
  const read = new FeedRead(vaultId, afterChange, limits);
  // By place: writes made while the feed is read may bring a section again, or end its node.
  const writes = new Map<string, ServedWrite>();
  const ended = new Map<string, ServedEnd>();
  const limit = Math.min(PAGE, limits.maxPageSize);
  for (let isDone = false; !isDone;) {
    const query = { limit, ...(read.after === 0 ? {} : { afterChange: read.after }) };
    const page = await answer(
      api.GET('/vaults/{vaultId}/sections', { params: { path: { vaultId }, query } }),
      sectionPage,
    );
    isDone = read.take(page);
    for (const write of page.items) {
      writes.delete(placeKey(write));
      writes.set(placeKey(write), write);
    }
    for (const end of page.ended) ended.set(end.nodeId, end);
  }
  return {
    writes: [...writes.values()].filter(({ nodeId }) => !ended.has(nodeId)),
    ended: [...ended.values()],
    through: read.after,
  };
}
