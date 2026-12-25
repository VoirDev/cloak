import {
  generateVaultKey,
  keyCommitment,
  keysDigest,
  sealEnvelope,
  toBase64Url,
  type VaultKind,
} from '@voirdev/cloak-crypto';

import { isCloakApiError } from '../errors/CloakApiError.ts';
import { CloakInputError } from '../errors/CloakInputError.ts';
import { isId } from '../ids.ts';
import type { SessionContext } from '../SessionContext.ts';
import { applyChanges } from './applyChanges.ts';
import { ChangeRequest } from './ChangeRequest.ts';
import type { OpenVault } from './OpenVault.ts';
import { openedBy } from './VaultBook.ts';

/**
 * Creates a vault with the user as its owner, accepted by them (`PROTOCOL.md` §12.3). Called again
 * with the same id it makes no second one.
 *
 * @param context The session.
 * @param vaultId Its id, chosen before.
 * @param kind `personal` or `shared`, for good.
 * @returns The vault.
 * @throws {CloakApiError} `already_exists` when the id is of another vault.
 */
export async function createVault(
  context: SessionContext,
  vaultId: string,
  kind: VaultKind,
): Promise<OpenVault> {
  const { book, keyring, self } = context;
  const { userId, keyVersion: userKeyVersion } = self;
  if (!isId(vaultId))
    throw new CloakInputError('A vault id is a lowercase UUID, as `newVaultId` makes it');
  // Untyped callers may leave it out, and it has no default.
  if (!(['personal', 'shared'] as readonly unknown[]).includes(kind))
    throw new CloakInputError('A vault is personal or shared');
  const key = generateVaultKey();
  try {
    const request = new ChangeRequest(self, keyring.trust, vaultId);
    const log = request.sign({
      kind: 'vault_created',
      vaultKind: kind,
      keyVersion: 1,
      role: 'owner',
      subjectUserId: userId,
      subjectKeys: keysDigest(self.keys),
      subjectKeyVersion: userKeyVersion,
      keyCommitment: keyCommitment(key, vaultId, 1),
    });
    const recipient = { userId, userKeyVersion };
    const sealed = await sealEnvelope(self.keys.encryptionPublicKey, vaultId, 1, recipient, key);
    request.add({
      type: 'create_vault',
      keyEnvelope: toBase64Url(sealed),
      log,
      acceptance: request.accept(),
    });
    return openedBy(await applyChanges(context, { request }));
  } catch (error: unknown) {
    if (!isCloakApiError(error, 'already_exists')) throw error;
    const vault = await openOrNothing(() => book.open(vaultId));
    const isOwn =
      vault?.state.points[0]?.authorUserId === userId &&
      vault.state.kind === kind &&
      vault.accepted;
    if (!isOwn) throw error;
    return vault;
  } finally {
    key.fill(0);
  }
}

/** A vault, unless the user cannot see it. */
async function openOrNothing(open: () => Promise<OpenVault>): Promise<OpenVault | undefined> {
  try {
    return await open();
  } catch (error: unknown) {
    if (isCloakApiError(error, 'not_found')) return undefined;
    throw error;
  }
}
