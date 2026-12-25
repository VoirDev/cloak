import {
  entryHash,
  keysDigest,
  signLogEntry,
  type LogEntry,
  type LogEntryFields,
} from '@voirdev/cloak-crypto';

import { settled } from '../api/outcome.ts';
import { changedVault, vaultBatch, type VaultView } from '../api/shapes.ts';
import { answer, type Schemas } from '../api/transport.ts';
import { isCloakApiError } from '../errors/CloakApiError.ts';
import { CloakKeyChangedError } from '../errors/CloakKeyChangedError.ts';
import { CloakVaultLogError } from '../errors/CloakVaultLogError.ts';
import type { SessionContext } from '../SessionContext.ts';
import { applyChanges, positionOf, retrying } from './applyChanges.ts';
import { ChangeRequest, entryBody } from './ChangeRequest.ts';
import { addOwnKeys, committedKeys } from './changeVault.ts';
import { openedBy, type VaultReading } from './VaultBook.ts';

/**
 * Leaves a vault, or declines one the user has not accepted (`PROTOCOL.md` §12.4). Someone who is
 * out of it already has nothing left to do, and a vault that does not verify is left all the same
 * (§7.6).
 *
 * @param context The session.
 * @param vaultId The vault.
 */
export async function leaveVault(context: SessionContext, vaultId: string): Promise<void> {
  const { book, keyring, self } = context;
  await retrying(
    {
      read: async (): Promise<VaultReading> => {
        const reading = (await book.readAll([vaultId])).get(vaultId);
        if (reading === undefined) throw new RangeError('The vault was not read');
        return reading;
      },
      at: (reading) =>
        reading.status === 'open' ? positionOf(keyring, reading.vault) : reading.status,
    },
    async (reading) => {
      if (reading.status === 'ended') return;
      if (reading.status === 'failed' && isUnverified(reading.error)) {
        await leaveUnverified(context, vaultId, reading.error);
        return;
      }
      const vault = openedBy(reading);
      const request = new ChangeRequest(self, keyring.trust, vaultId, vault.state);
      addOwnKeys(self, request);
      request.append({ kind: 'member_removed', ...committedKeys(request, self.userId) });
      await applyChanges(context, { request, vault });
    },
  );
}

/** Whether a vault was refused for what it shows, rather than not read at all. */
export function isUnverified(error: unknown): boolean {
  return error instanceof CloakVaultLogError || error instanceof CloakKeyChangedError;
}

/**
 * Signs the user's departure on the head the server names (`PROTOCOL.md` §7.6). It gives nobody
 * anything, so nothing of the vault has to hold for it.
 */
async function leaveUnverified(
  context: SessionContext,
  vaultId: string,
  refusal: unknown,
): Promise<void> {
  const { api, self } = context;
  const viewed = async (): Promise<VaultView | undefined> => {
    const { items } = await answer(
      api.POST('/vaults/batch-get', { body: { items: [{ vaultId }] } }),
      vaultBatch,
    );
    return items[0]?.vaultId === vaultId ? items[0].vault : undefined;
  };
  const view = await viewed();
  if (view === undefined) throw refusal;
  // The server's word again: which of the user's keys the vault commits.
  const committed = view.acceptance?.keyVersion ?? self.keyVersion;
  const send = (committedKeyVersion: number): Promise<true> =>
    settled<true>({
      send: async () => {
        const changes = departure(context, view, committedKeyVersion);
        await answer(
          api.POST('/vaults/{vaultId}/changes', {
            params: { path: { vaultId } },
            body: { changes },
          }),
          changedVault,
        );
        return true;
      },
      look: async () => ((await viewed()) === undefined ? true : undefined),
      refusedWhenDone: ['not_found'],
    });
  try {
    await send(committed);
  } catch (error: unknown) {
    if (!isCloakApiError(error, 'identity_version_conflict')) throw error;
    // It has them already, or some version the server did not name.
    await send(committed < self.keyVersion ? self.keyVersion : 0);
  }
}

/** The entries of a departure on an unverified head, the user's new keys first if they are not there. */
function departure(
  { self }: SessionContext,
  view: VaultView,
  committedKeyVersion: number,
): Schemas['Change'][] {
  const { userId, keyVersion: authorKeyVersion, keys, secrets } = self;
  const entries: Schemas['Change'][] = [];
  let seq = view.logSeq;
  let previousHash = view.logHeadHash;
  const kinds =
    committedKeyVersion < self.keyVersion
      ? (['member_keys_replaced', 'member_removed'] as const)
      : (['member_removed'] as const);
  for (const kind of kinds) {
    seq += 1;
    const fields: LogEntryFields = {
      kind,
      vaultId: view.id,
      seq,
      previousHash,
      keyVersion: view.keyVersion,
      subjectUserId: userId,
      subjectKeys: keysDigest(keys),
      subjectKeyVersion: authorKeyVersion,
      authorUserId: userId,
      authorKeyVersion,
    };
    previousHash = entryHash(fields);
    const entry: LogEntry = {
      ...fields,
      entryHash: previousHash,
      signature: signLogEntry(fields, secrets.signingSeed),
    };
    entries.push({ type: 'append_entry', log: entryBody(entry) });
  }
  return entries;
}
