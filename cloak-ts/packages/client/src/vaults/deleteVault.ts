import { logHead } from '@voirdev/cloak-crypto';

import { CloakAccessEndedError } from '../errors/CloakAccessEndedError.ts';
import type { SessionContext } from '../SessionContext.ts';
import { addOwnKeys, changeVault } from './changeVault.ts';
import { requireAcceptedBefore, requireRole } from './requirements.ts';

/**
 * Deletes a vault with everything in it, for everyone (`PROTOCOL.md` §12.3). One that is deleted
 * already has nothing left to do.
 *
 * @param context The session.
 * @param vaultId The vault, the user's own.
 */
export async function deleteVault(context: SessionContext, vaultId: string): Promise<void> {
  try {
    await changeVault(context, vaultId, (vault, request) => {
      requireAcceptedBefore(vault);
      requireRole(vault, 'owner');
      addOwnKeys(context.self, request);
      const { keyVersion } = logHead(request.state);
      request.append({ kind: 'vault_deleted', keyVersion });
    });
  } catch (error: unknown) {
    const isDone = error instanceof CloakAccessEndedError && error.reason === 'vault_deleted';
    if (!isDone) throw error;
  }
}
