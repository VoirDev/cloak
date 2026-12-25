import { readListing } from '../api/listing.ts';
import { vaultPage, type VaultView } from '../api/shapes.ts';
import { answer } from '../api/transport.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { VaultReading } from './VaultBook.ts';
import { VAULTS } from './vaultRecords.ts';

/** A vault the user accepted at any time, as it reads now. */
export interface OwnVault {
  /** The vault. */
  readonly vaultId: string;
  /** What reading it gave. */
  readonly reading: VaultReading;
  /** The server's view of it, not verified; absent for one only this device remembers. */
  readonly listed?: VaultView | undefined;
}

/** How many vaults a person can have accepted (`PROTOCOL.md` §13). */
const MAX_ACCEPTED_VAULTS = 5_000;

/**
 * Reads every vault the user accepted: those the server lists, and those this device remembers,
 * since a server could leave one out (`PROTOCOL.md` §5.6).
 *
 * @param context The session.
 * @param refresh Whether to learn first of newer keys of the members this device knows.
 * @returns The vaults; one that does not open keeps no other from opening.
 */
export async function readOwnVaults(
  context: SessionContext,
  refresh = false,
): Promise<readonly OwnVault[]> {
  const { api, book, local } = context;
  const names = await local.names(VAULTS);
  const remembered = names.flatMap((name) => name.split('/')[1] ?? []);
  const views = await readListing(
    (cursor) => {
      const query = { limit: 100, ...(cursor === undefined ? {} : { cursor }) };
      return answer(api.GET('/vaults', { params: { query } }), vaultPage);
    },
    ({ id }) => id,
    MAX_ACCEPTED_VAULTS,
  );
  const listed = new Map(views.map((view) => [view.id, view]));
  const readings = await book.readAll([...listed.keys(), ...remembered], refresh);
  return [...readings].map(([vaultId, reading]) => ({
    vaultId,
    reading,
    listed: listed.get(vaultId),
  }));
}
