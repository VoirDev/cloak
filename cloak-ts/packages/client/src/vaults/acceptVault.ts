import { CloakMembersChangedError } from '../errors/CloakMembersChangedError.ts';
import type { SessionContext } from '../SessionContext.ts';
import { roleIncludes } from '@voirdev/cloak-crypto';
import { addOwnKeys, changeVault } from './changeVault.ts';
import type { OpenVault } from './OpenVault.ts';
import { requireGenuineHolders } from './requirements.ts';
import { rotateVault } from './rotateVault.ts';
import { openedBy } from './VaultBook.ts';
import { describeVault, sameMembers, type VerifiedVault } from './VerifiedVault.ts';

/**
 * Accepts a vault on the user's decision (`PROTOCOL.md` §12.4), or anew once they looked at it after
 * replacing their keys (§5.6). It is accepted once: a vault with a standing acceptance only vouches on this
 * device again, when a false member had kept it from that.
 *
 * @param context The session.
 * @param shown The vault as the user was shown it.
 * @returns The vault, vouching for its members.
 * @throws {CloakMembersChangedError} when its members or their roles are others by now.
 * @throws {CloakKeyUnavailableError} when the key the user was sent does not open.
 */
export async function acceptVault(
  context: SessionContext,
  shown: VerifiedVault,
): Promise<OpenVault> {
  const { book, keyring } = context;
  const requireSame = async (vault: OpenVault): Promise<void> => {
    requireGenuineHolders(vault, keyring);
    const { members } = await describeVault(context, vault);
    if (!sameMembers(members, shown.members)) throw new CloakMembersChangedError(vault.id, members);
  };
  const vault = await book.open(shown.id);
  await requireSame(vault);
  if (vault.accepted) {
    await book.trustAgain(vault.id);
    return book.open(vault.id);
  }
  return acceptAgain(context, vault, requireSame);
}

/**
 * Signs the user's acceptance. In a vault they had accepted with replaced keys it first records the
 * new ones and, where they may, changes the vault key the old ones open (`PROTOCOL.md` §5.6 step 3).
 *
 * @param context The session.
 * @param vault The vault.
 * @param check Judges the vault again right before the signature.
 * @returns The vault afterwards.
 */
export async function acceptAgain(
  context: SessionContext,
  vault: OpenVault,
  check: (vault: OpenVault) => Promise<void> | void,
): Promise<OpenVault> {
  const { keys, self } = context;
  const { id, me, acceptance } = vault;
  if (acceptance !== undefined) {
    openedBy(
      await changeVault(context, id, (_, request) => {
        addOwnKeys(self, request);
      }),
    );
    if (roleIncludes(me.role, 'admin')) await rotateVault(context, id);
  }
  return openedBy(
    await changeVault(context, id, async (now, request) => {
      if (now.accepted) return;
      await check(now);
      await keys.current(now);
      request.add({ type: 'accept_vault', acceptance: request.accept() });
    }),
  );
}
