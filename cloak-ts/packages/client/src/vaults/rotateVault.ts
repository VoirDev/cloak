import {
  generateVaultKey,
  keyCommitment,
  logHead,
  sealEnvelope,
  toBase64Url,
  trustedKeys,
  wrapPreviousKey,
  type VaultLogState,
} from '@voirdev/cloak-crypto';

import type { Schemas } from '../api/transport.ts';
import { isCloakApiError } from '../errors/CloakApiError.ts';
import { CloakVaultLogError } from '../errors/CloakVaultLogError.ts';
import { endsSession } from '../errors/endsSession.ts';
import type { SessionContext } from '../SessionContext.ts';
import { applyChanges, isMoved, positionOf } from './applyChanges.ts';
import { ChangeRequest } from './ChangeRequest.ts';
import { addOwnKeys, changeVault } from './changeVault.ts';
import { LatestWrites } from './LatestWrites.ts';
import type { OpenVault } from './OpenVault.ts';
import { requireAcceptedBefore, requireGenuineMembers, requireRole } from './requirements.ts';
import { openedBy } from './VaultBook.ts';

/** How long a rotation goes on while others keep changing the vault (`PROTOCOL.md` §7.4). */
const PATIENCE_MS = 60_000;

/**
 * Gives a vault a new key (`PROTOCOL.md` §7.4). When others write or replace their keys meanwhile it
 * compares and signs again, and when another client was faster it has nothing left to do.
 *
 * @param context The session.
 * @param vaultId The vault.
 * @param options What to do when no rotation is due.
 * @param options.isWanted Whether the user asked for a new key all the same.
 * @returns The vault afterwards.
 */
export async function rotateVault(
  context: SessionContext,
  vaultId: string,
  { isWanted = false }: { readonly isWanted?: boolean | undefined } = {},
): Promise<OpenVault> {
  const { book, keyring, self } = context;
  const giveUpAt = Date.now() + PATIENCE_MS;
  const requireRight = (vault: OpenVault): void => {
    requireAcceptedBefore(vault);
    requireRole(vault, 'admin');
    requireGenuineMembers(vault, keyring);
  };
  // A rotation is alone in its request, so the user's own new keys go before it.
  let vault = openedBy(
    await changeVault(context, vaultId, (now, request) => {
      if (!isWanted && !now.state.rotationDue) return;
      requireRight(now);
      addOwnKeys(self, request);
    }),
  );
  await keyring.load(vault.state.members.keys(), true);
  const { keyVersion: before } = logHead(vault.state);
  const isDone = ({ state }: OpenVault): boolean =>
    !state.rotationDue && (!isWanted || logHead(state).keyVersion > before);

  const writes = new LatestWrites(context, vaultId);
  let isUpToDate = false;
  let signedAt: string | undefined;
  let refusal: unknown;
  while (!isDone(vault)) {
    requireRight(vault);
    if (!isUpToDate) await writes.refresh();
    const checkpoint = await writes.checkpoint(vault);
    const at = `${positionOf(keyring, vault)}/${toBase64Url(checkpoint)}/${String(writes.through)}`;
    if (at === signedAt) throw refusal;
    signedAt = at;
    const request = new ChangeRequest(self, keyring.trust, vaultId, vault.state);
    try {
      await addRotation(context, request, vault, checkpoint, writes.through);
      return openedBy(await applyChanges(context, { request, vault }));
    } catch (error: unknown) {
      if (!isMoved(error) || Date.now() >= giveUpAt) throw error;
      refusal = error;
    }
    isUpToDate = isCloakApiError(refusal) && (await writes.take(refusal.changes));
    if (isCloakApiError(refusal)) await keyring.load(refusal.userIds, true);
    vault = await book.open(vaultId);
  }
  return vault;
}

/**
 * Rotates a vault's key when that is due after a change the user made, and leaves it due when it does
 * not get through: `unfinished()` lists it, and any admin's client goes on (`PROTOCOL.md` §7.4).
 *
 * @param context The session.
 * @param vault The vault after the change.
 * @returns The vault; its `rotationDue` tells whether the key is still old.
 */
export async function rotateIfPossible(
  context: SessionContext,
  vault: OpenVault,
): Promise<OpenVault> {
  if (!vault.state.rotationDue) return vault;
  try {
    return await rotateVault(context, vault.id);
  } catch (error: unknown) {
    if (endsSession(error)) throw error;
    return vault;
  }
}

/** Adds the rotation of a vault to a request: the next key, sealed to everyone in it. */
async function addRotation(
  context: SessionContext,
  request: ChangeRequest,
  vault: OpenVault,
  checkpoint: Uint8Array,
  throughChangeSeq: number,
): Promise<void> {
  const { id: vaultId, state } = vault;
  const keyVersion = logHead(state).keyVersion + 1;
  // It wraps the newest key the user can open: being sent a wrong one never holds up a rotation.
  const previous = await context.keys.newest(vault);
  const next = generateVaultKey();
  try {
    const log = request.sign({
      kind: 'key_rotated',
      keyVersion,
      keyCommitment: keyCommitment(next, vaultId, keyVersion),
      checkpoint,
    });
    const previousVersion = previous?.keyVersion ?? 0;
    const link = { vaultId, keyVersion, previousVersion };
    request.add({
      type: 'rotate_vault',
      previousVersion,
      ...(previous && {
        previousWrappedKey: toBase64Url(wrapPreviousKey(next, link, previous.key)),
      }),
      envelopes: await envelopesFor(context, state, keyVersion, next),
      throughChangeSeq,
      log,
    });
  } finally {
    next.fill(0);
  }
}

/** Seals a new key to every member who is not deleted, each at their newest version (§6.3). */
async function envelopesFor(
  { keyring }: SessionContext,
  { vaultId, members }: VaultLogState,
  keyVersion: number,
  key: Uint8Array,
): Promise<Schemas['MemberEnvelope'][]> {
  const envelopes: Schemas['MemberEnvelope'][] = [];
  for (const [userId, member] of members) {
    if (keyring.isDeleted(userId)) continue;
    const keys = keyring.newest(userId);
    // The newest version counts only on the chain of the committed one.
    if (keys === undefined || trustedKeys(keyring.trust, userId, member) === undefined)
      throw new CloakVaultLogError(vaultId, 'unverified_keys');
    const recipient = { userId, userKeyVersion: keys.keyVersion };
    const sealed = await sealEnvelope(
      keys.encryptionPublicKey,
      vaultId,
      keyVersion,
      recipient,
      key,
    );
    envelopes.push({ ...recipient, keyEnvelope: toBase64Url(sealed) });
  }
  return envelopes;
}
