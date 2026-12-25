import { equalBytes, headerWriteHash, type SectionHeaderFields } from '@voirdev/cloak-crypto';

import { headerBatch, type ServedEnd, type ServedHeader } from '../api/shapes.ts';
import { answer } from '../api/transport.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';
import type { SessionContext } from '../SessionContext.ts';
import { hashed } from './judgeWrites.ts';
import { placeKey, type SectionPlace } from './sectionMarks.ts';

/** Most sections one request asks about. */
const BATCH = 100;

/** What the server stores of sections asked for by address, not judged. */
export interface StoredSections {
  /** Latest writes, deletions too, by {@link placeKey}, each with its computed `writeHash`. */
  readonly writes: ReadonlyMap<string, ServedHeader>;
  /** The ends of nodes that ended. */
  readonly ended: ReadonlyMap<string, ServedEnd>;
}

/**
 * Asks for the latest writes of sections. Every section must be answered: with a write, with the end
 * of its node, or as missing.
 *
 * @param context The session.
 * @param vaultId The vault.
 * @param places The sections, each once.
 * @returns What the server stores of them.
 */
export async function askForSections(
  { api }: SessionContext,
  vaultId: string,
  places: readonly SectionPlace[],
): Promise<StoredSections> {
  const writes = new Map<string, ServedHeader>();
  const ended = new Map<string, ServedEnd>();
  for (let index = 0; index < places.length; index += BATCH) {
    const asked = places
      .slice(index, index + BATCH)
      .map(({ nodeId, sectionName }) => ({ nodeId, sectionName }));
    const batch = await answer(
      api.POST('/vaults/{vaultId}/section-headers/batch-get', {
        params: { path: { vaultId } },
        body: { sections: asked },
      }),
      headerBatch,
    );
    const wanted = new Set(asked.map(placeKey));
    const missing = new Set(batch.missing.map(placeKey));
    for (const header of batch.items) {
      if (header.vaultId !== vaultId || !wanted.has(placeKey(header)))
        throw new CloakApiError(200, undefined);
      writes.set(placeKey(header), hashed(header));
    }
    for (const end of batch.ended) ended.set(end.nodeId, end);
    const isWhole = asked.every(
      (place) =>
        writes.has(placeKey(place)) || ended.has(place.nodeId) || missing.has(placeKey(place)),
    );
    if (!isWhole) throw new CloakApiError(200, undefined);
  }
  return { writes, ended };
}

/**
 * Whether what is stored of a section shows that a write was made: it is the latest one, or the next
 * chains to it.
 *
 * @param stored The section's latest write.
 * @param write The write.
 * @returns Whether it was stored.
 */
export function holdsWrite(stored: ServedHeader | undefined, write: SectionHeaderFields): boolean {
  if (stored === undefined) return false;
  const hash = headerWriteHash(write);
  const { previousWriteHash } = stored;
  return (
    equalBytes(stored.writeHash, hash) ||
    (previousWriteHash !== undefined && equalBytes(previousWriteHash, hash))
  );
}
