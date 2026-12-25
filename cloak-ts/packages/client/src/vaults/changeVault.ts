import { keysDigest, logHead } from '@voirdev/cloak-crypto';

import type { Self } from '../account/Self.ts';
import type { SessionContext } from '../SessionContext.ts';
import { applyChanges, positionOf, retrying } from './applyChanges.ts';
import { ChangeRequest, type EntryContent } from './ChangeRequest.ts';
import type { OpenVault } from './OpenVault.ts';
import type { VaultReading } from './VaultBook.ts';

/** How {@link changeVault} reads the vault. */
export interface ChangeOptions {
  /** Cloak ids of people whose newest keys the change depends on. */
  readonly people?: readonly string[] | undefined;
}

/**
 * Changes one vault by one request built on its freshly verified log, and builds it again when
 * somebody else changed the vault first.
 *
 * @param context The session.
 * @param vaultId The vault.
 * @param build Checks the change and adds it to the request; nothing is sent when it adds nothing.
 * @param options What else to read.
 * @returns The vault afterwards.
 */
export function changeVault(
  context: SessionContext,
  vaultId: string,
  build: (vault: OpenVault, request: ChangeRequest) => Promise<void> | void,
  { people = [] }: ChangeOptions = {},
): Promise<VaultReading> {
  const { book, keyring, self } = context;
  const newest = (): string =>
    people.map((userId) => String(keyring.newest(userId)?.keyVersion)).join('.');
  return retrying(
    {
      read: async () => {
        await keyring.load(people, true);
        return book.open(vaultId);
      },
      at: (vault) => `${positionOf(keyring, vault)};${newest()}`,
    },
    async (vault) => {
      const request = new ChangeRequest(self, keyring.trust, vaultId, vault.state);
      await build(vault, request);
      if (request.changes.length === 0) return { status: 'open', vault };
      return applyChanges(context, { request, vault });
    },
  );
}

/**
 * Records the user's current keys in a vault that still commits older ones (`PROTOCOL.md` §5.6 step
 * 3.1), which any other entry of theirs has to follow.
 *
 * @param self The user.
 * @param request The request; it stays as it is when the vault has the current keys.
 */
export function addOwnKeys(self: Self, request: ChangeRequest): void {
  const { userId, keyVersion, keys } = self;
  const committed = request.state.members.get(userId)?.keyVersion ?? keyVersion;
  if (committed >= keyVersion) return;
  request.append({
    kind: 'member_keys_replaced',
    keyVersion: logHead(request.state).keyVersion,
    subjectUserId: userId,
    subjectKeys: keysDigest(keys),
    subjectKeyVersion: keyVersion,
  });
}

/**
 * Names a member at their committed keys, for an entry about them.
 *
 * @param request The request the entry is for.
 * @param userId Cloak id of the member.
 * @returns The entry's fields about them.
 */
export function committedKeys(
  { state }: ChangeRequest,
  userId: string,
): Pick<EntryContent, 'keyVersion' | 'subjectUserId' | 'subjectKeys' | 'subjectKeyVersion'> {
  const member = state.members.get(userId);
  if (member === undefined) throw new RangeError('Only a member is named at committed keys');
  return {
    keyVersion: logHead(state).keyVersion,
    subjectUserId: userId,
    subjectKeys: member.keysDigest,
    subjectKeyVersion: member.keyVersion,
  };
}
