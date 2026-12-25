import { membershipAt, roleIncludes, type VaultLogState } from '@voirdev/cloak-crypto';

import { endsSession } from '../errors/endsSession.ts';
import { namedError } from '../errors/namedError.ts';
import type { SessionContext } from '../SessionContext.ts';
import { acceptAgain } from './acceptVault.ts';
import { addOwnKeys, changeVault } from './changeVault.ts';
import { lastRotation, type OpenVault } from './OpenVault.ts';
import { readOwnVaults } from './ownVaults.ts';
import { requireGenuineHolders } from './requirements.ts';
import { rotateVault } from './rotateVault.ts';
import { openedBy } from './VaultBook.ts';

/**
 * What a vault needs:
 *
 * - `new_keys`: the user's new keys are not recorded there yet, or the acceptance is not renewed;
 * - `rotation`: someone lost access or replaced their keys, and the vault key is still old;
 * - `answer`: the user looks at the members and accepts the vault anew, or leaves it (`PROTOCOL.md` §5.6);
 * - `unavailable`: it does not open or verify now, or the server left it out.
 */
export type VaultNeed = 'new_keys' | 'rotation' | 'answer' | 'unavailable';

/** One thing left to do in a vault. */
export interface UnfinishedWork {
  /** The vault. */
  readonly vaultId: string;
  /** What it needs. */
  readonly needs: VaultNeed;
  /**
   * Host user ids of whom it is about: who lost access or replaced their keys; empty when it is about
   * nobody else.
   */
  readonly userIds: readonly string[];
  /**
   * What stopped it, to act on by its `kind`: for `unavailable` why the vault does not open, and from
   * `settle()` also what kept `new_keys` or `rotation` from being done.
   */
  readonly error?: unknown;
}

/**
 * Lists what is left to do, derived from the signed logs alone.
 *
 * @param context The session.
 * @param stopped What stopped the vaults {@link finishWork} just tried.
 * @returns It, one item for each thing a vault needs.
 */
export async function unfinishedWork(
  context: SessionContext,
  stopped: ReadonlyMap<string, unknown> = new Map(),
): Promise<readonly UnfinishedWork[]> {
  const { keyring, self } = context;
  const work: UnfinishedWork[] = [];
  for (const { vaultId, reading } of await readOwnVaults(context, true)) {
    const add = (needs: VaultNeed, userIds: readonly string[] = [], error?: unknown): void => {
      work.push({
        vaultId,
        needs,
        userIds: userIds.map((userId) => keyring.nameOf(userId)),
        ...(error !== undefined && { error: namedError(error, keyring) }),
      });
    };
    const cause = stopped.get(vaultId);
    if (reading.status === 'ended') continue;
    if (reading.status === 'failed') {
      add('unavailable', [], reading.error);
      continue;
    }
    const { vault } = reading;
    const { state, me } = vault;
    if (!vault.accepted) {
      const isAsked = needsAnswer(vault);
      if (isAsked) add('answer');
      if (me.keyVersion < self.keyVersion || !isAsked) add('new_keys', [], cause);
    }
    if (state.rotationDue) add('rotation', causesOfRotation(state), cause);
  }
  return work;
}

/** Who lost access or replaced their keys since the vault key was last changed (§7.4). */
function causesOfRotation(state: VaultLogState): readonly string[] {
  const rotated = lastRotation(state);
  return [...state.history].flatMap(([userId, changes]) => {
    const isCause = changes.some(({ seq, membership }) => {
      if (seq <= rotated) return false;
      const before = membershipAt(state, userId, seq - 1);
      if (before === undefined) return false;
      if (membership === undefined || membership.keyVersion > before.keyVersion) return true;
      return roleIncludes(before.role, 'editor') && !roleIncludes(membership.role, 'editor');
    });
    return isCause ? [userId] : [];
  });
}

/**
 * Finishes what needs no decision of the user, one vault at a time (`PROTOCOL.md` §5.6, §7.4). A
 * vault that fails holds up no other, and stays in {@link unfinishedWork}.
 *
 * @param context The session.
 * @returns What stopped each vault that failed, by vault id.
 */
export async function finishWork(context: SessionContext): Promise<ReadonlyMap<string, unknown>> {
  const stopped = new Map<string, unknown>();
  for (const { vaultId, reading } of await readOwnVaults(context, true)) {
    if (reading.status !== 'open') continue;
    try {
      await finishVault(context, reading.vault);
    } catch (error: unknown) {
      if (endsSession(error)) throw error;
      stopped.set(vaultId, error);
    }
  }
  return stopped;
}

/** Takes the steps left in one vault. */
async function finishVault(context: SessionContext, opened: OpenVault): Promise<void> {
  const { keyring, self } = context;
  let vault = opened;
  // An acceptance the server calls standing but that does not hold is the user's to answer.
  if (vault.acceptance === undefined) return;
  if (vault.me.keyVersion < self.keyVersion)
    vault = openedBy(
      await changeVault(context, vault.id, (_, request) => {
        addOwnKeys(self, request);
      }),
    );
  if (vault.state.rotationDue && roleIncludes(vault.me.role, 'admin'))
    vault = await rotateVault(context, vault.id);
  if (vault.accepted || needsAnswer(vault)) return;
  await acceptAgain(context, vault, (now) => {
    requireGenuineHolders(now, keyring);
  });
}

/**
 * Whether a vault that is not accepted with the user's current keys waits for them (`PROTOCOL.md`
 * §5.6): whoever held the old keys may have let somebody into a shared one.
 */
function needsAnswer({ acceptance, state }: OpenVault): boolean {
  return acceptance === undefined || state.kind === 'shared';
}
