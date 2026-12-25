import { identityDeletionMessage, sign, toBase64Url } from '@voirdev/cloak-crypto';

import { settled } from '../api/outcome.ts';
import { sentInTime } from '../api/ServerInfo.ts';
import { done } from '../api/transport.ts';
import { CloakAccountNotEmptyError } from '../errors/CloakAccountNotEmptyError.ts';
import { isCloakApiError } from '../errors/CloakApiError.ts';
import type { SessionContext } from '../SessionContext.ts';
import { deleteVault } from '../vaults/deleteVault.ts';
import { isUnverified, leaveVault } from '../vaults/leaveVault.ts';
import { readOwnVaults, type OwnVault } from '../vaults/ownVaults.ts';
import { readIdentity } from './ownIdentity.ts';

/** How far an account deletion got. */
export interface DeletionProgress {
  /** Vaults left or deleted by now. */
  readonly done: number;
  /** Vaults to leave or delete in all. */
  readonly total: number;
}

/** What becomes of a vault when its member deletes their account (`PROTOCOL.md` §5.7). */
type VaultEnd = 'delete' | 'leave' | 'leaveToServer' | 'holdsUp';

/**
 * Empties and deletes the user's account step by step (`PROTOCOL.md` §5.7), then drops everything the
 * device keeps for them. Called again after it stopped halfway, it goes on.
 *
 * @param context The session, which the caller closes afterwards.
 * @param recoverySeed The user's recovery signing key.
 * @param onProgress Told after each vault.
 * @throws {CloakAccountNotEmptyError} while the user owns vaults with other members. Nothing is
 *   changed then.
 */
export async function deleteAccount(
  context: SessionContext,
  recoverySeed: Uint8Array,
  onProgress?: (progress: DeletionProgress) => void,
): Promise<void> {
  try {
    await emptyAccount(context, onProgress);
    await deleteIdentity(context, recoverySeed);
  } catch (error: unknown) {
    // Gone already: an earlier try was applied, and its response was lost.
    if (!isCloakApiError(error, 'identity_deleted')) throw error;
  }
  await context.local.clear();
}

/** Leaves and deletes the user's vaults, one by one. */
async function emptyAccount(
  context: SessionContext,
  onProgress?: (progress: DeletionProgress) => void,
): Promise<void> {
  const ends = new Map<string, VaultEnd>();
  for (const vault of await readOwnVaults(context, true)) {
    const end = endOf(context, vault);
    if (end !== undefined) ends.set(vault.vaultId, end);
  }
  const holding = [...ends].filter(([, end]) => end === 'holdsUp').map(([vaultId]) => vaultId);
  if (holding.length > 0) throw new CloakAccountNotEmptyError(holding);

  // Others' vaults first: stopped halfway, the user still has everything of their own.
  const steps = [...ends]
    .filter(([, end]) => end !== 'leaveToServer')
    .sort(([, one], [, other]) => Number(one === 'delete') - Number(other === 'delete'));
  for (const [index, [vaultId, end]] of steps.entries()) {
    if (end === 'delete') await deleteVault(context, vaultId);
    else await leaveVault(context, vaultId);
    onProgress?.({ done: index + 1, total: steps.length });
  }
}

/** What becomes of a vault; `undefined` for one that is none of the user's any more. */
function endOf(
  { keyring, self }: SessionContext,
  { reading, listed }: OwnVault,
): VaultEnd | undefined {
  if (reading.status === 'ended') return undefined;
  if (reading.status === 'failed') {
    // One the server does not list cannot be left, and holds up nothing.
    if (listed === undefined) return undefined;
    if (!isUnverified(reading.error)) throw reading.error;
    // The server's word: it decides only who is asked to end it, and the server refuses if it lied.
    return listed.role === 'owner' ? 'leaveToServer' : 'leave';
  }
  const { state, me, acceptance } = reading.vault;
  if (me.role !== 'owner') return 'leave';
  const others = [...state.members.keys()].filter((userId) => userId !== self.userId);
  // The mark is unsigned: nothing is signed because of it, and the server removes such a vault.
  if (others.some((userId) => !keyring.isDeleted(userId))) return 'holdsUp';
  return others.length === 0 && acceptance !== undefined ? 'delete' : 'leaveToServer';
}

/** Sends the last request; the account is gone when the server says so after it. */
async function deleteIdentity(
  { api, self, server }: SessionContext,
  recoverySeed: Uint8Array,
): Promise<void> {
  const { userId, keyVersion, secrets } = self;
  const { credentialsVersion } = await readIdentity(api);
  await sentInTime(server, (notAfter) => {
    const message = identityDeletionMessage({ userId, keyVersion, credentialsVersion, notAfter });
    const body = {
      keyVersion,
      credentialsVersion,
      notAfter,
      signature: toBase64Url(sign(secrets.signingSeed, message)),
      recoverySignature: toBase64Url(sign(recoverySeed, message)),
    };
    return settled<true>({
      send: async () => {
        await done(api.POST('/identity/deletion', { body }));
        return true;
      },
      look: async () => {
        try {
          await readIdentity(api);
          return undefined;
        } catch (error: unknown) {
          if (isCloakApiError(error, 'identity_deleted')) return true;
          throw error;
        }
      },
      refusedWhenDone: ['identity_deleted'],
    });
  });
}
