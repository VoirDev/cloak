import { cloakUserId } from '@voirdev/cloak-crypto';

import { CloakInputError } from '../errors/CloakInputError.ts';
import { CloakNotAMemberError } from '../errors/CloakNotAMemberError.ts';
import { endsSession } from '../errors/endsSession.ts';
import type { SessionContext } from '../SessionContext.ts';
import { addOwnKeys, changeVault, committedKeys } from './changeVault.ts';
import type { OpenVault } from './OpenVault.ts';
import { requireAcceptedBefore, requireGenuineHolders, requireRole } from './requirements.ts';
import { rotateVault } from './rotateVault.ts';
import { openedBy } from './VaultBook.ts';

/** What a removal did in one vault. */
export interface RemovalResult {
  /** The vault. */
  readonly vaultId: string;
  /** Whether none of the people has access any more. */
  readonly removed: boolean;
  /** Whether the vault has a key none of them knows. When not, it stays in `unfinished()`. */
  readonly keyRotated: boolean;
  /** What went wrong; absent when both are done. */
  readonly error?: unknown;
}

/**
 * Takes access away in vaults the user chose: first in all of them, then each gets a new key
 * (`PROTOCOL.md` §7.4, §12.0). One vault that fails holds up no other.
 *
 * @param context The session.
 * @param vaultIds The vaults.
 * @param hostUserIds Who to remove.
 * @returns What was done in each, in the order given.
 */
export async function removeMembers(
  context: SessionContext,
  vaultIds: readonly string[],
  hostUserIds: readonly string[],
): Promise<readonly RemovalResult[]> {
  const people = new Map(hostUserIds.map((hostUserId) => [cloakUserId(hostUserId), hostUserId]));
  if (people.size === 0) throw new CloakInputError('Say who to remove');
  if (people.has(context.self.userId)) throw new CloakInputError('To go oneself is `leave`');

  const results = new Map<string, RemovalResult>();
  for (const vaultId of new Set(vaultIds))
    results.set(
      vaultId,
      await attempted({ vaultId, removed: false, keyRotated: false }, async () => {
        const { state } = await endAccess(context, vaultId, people);
        return { vaultId, removed: true, keyRotated: !state.rotationDue };
      }),
    );
  for (const [vaultId, result] of results)
    if (result.removed && !result.keyRotated)
      results.set(
        vaultId,
        await attempted(result, async () => {
          await rotateVault(context, vaultId);
          return { vaultId, removed: true, keyRotated: true };
        }),
      );
  return vaultIds.flatMap((vaultId) => results.get(vaultId) ?? []);
}

/** Removes the people who are in a vault, in one request. */
async function endAccess(
  context: SessionContext,
  vaultId: string,
  people: ReadonlyMap<string, string>,
): Promise<OpenVault> {
  const { keyring, self } = context;
  const reading = await changeVault(context, vaultId, (vault, request) => {
    const { members, history } = vault.state;
    const strangers = [...people].filter(([userId]) => !history.has(userId));
    if (strangers.length > 0) throw new CloakNotAMemberError(strangers.map(([, name]) => name));
    const leaving = [...people.keys()].filter((userId) => members.has(userId));
    if (leaving.length === 0) return;
    requireAcceptedBefore(vault);
    requireRole(vault, 'admin');
    // Who poses as somebody else is always removed, whoever else does so there too (§9).
    if (!leaving.every((userId) => vault.falseMembers.has(userId)))
      requireGenuineHolders(vault, keyring, new Set(leaving));
    addOwnKeys(self, request);
    for (const userId of leaving)
      request.append({ kind: 'member_removed', ...committedKeys(request, userId) });
  });
  return openedBy(reading);
}

/** Does one step in one vault; what fails is told in its result. */
async function attempted(
  before: RemovalResult,
  step: () => Promise<RemovalResult>,
): Promise<RemovalResult> {
  try {
    return await step();
  } catch (error: unknown) {
    if (endsSession(error)) throw error;
    return { ...before, error };
  }
}
