import {
  equalBytes,
  fingerprint,
  keysDigest,
  roleIncludes,
  trustedKeys,
  type Role,
} from '@voirdev/cloak-crypto';

import { CloakApiError } from '../errors/CloakApiError.ts';
import { CloakInvitationEndedError } from '../errors/CloakInvitationEndedError.ts';
import { CloakKeyChangedError } from '../errors/CloakKeyChangedError.ts';
import { CloakNotAcceptedError } from '../errors/CloakNotAcceptedError.ts';
import type { Keyring } from '../trust/Keyring.ts';
import { invitationEnded } from './invitations.ts';
import { keyHolders, type OpenVault } from './OpenVault.ts';

/**
 * Requires that the user accepted a vault with their current keys: until then they change nothing
 * there but what {@link requireAcceptedBefore} lets them (`PROTOCOL.md` §12.4).
 *
 * @param vault The vault.
 * @throws {CloakNotAcceptedError} when it waits for them.
 */
export function requireAccepted(vault: OpenVault): void {
  if (!vault.accepted) throw new CloakNotAcceptedError(vault.id);
}

/**
 * Requires that the user accepted a vault at any time since they became a member: enough to read it,
 * to take access away and to delete it (`PROTOCOL.md` §12.4).
 *
 * @param vault The vault.
 * @throws {CloakNotAcceptedError} when it is an invitation.
 */
export function requireAcceptedBefore(vault: OpenVault): void {
  if (vault.acceptance === undefined) throw new CloakNotAcceptedError(vault.id);
}

/**
 * Requires that no member of a vault has keys the user found false (`PROTOCOL.md` §9): anything signed
 * there could serve whoever poses as them.
 *
 * @param vault The vault.
 * @param keyring People's keys.
 * @throws {CloakKeyChangedError} naming one of them.
 */
export function requireGenuineMembers(vault: OpenVault, keyring: Keyring): void {
  for (const userId of vault.falseMembers) throw committedKeysAlarm(vault, keyring, userId);
}

/**
 * Requires besides {@link requireGenuineMembers} that nobody removed since holds the vault's key
 * under such keys, for everything but the rotation that ends it (`PROTOCOL.md` §9).
 *
 * @param vault The vault.
 * @param keyring People's keys.
 * @param removed Cloak ids of who is removed by the change.
 * @throws {CloakKeyChangedError} naming one who holds it.
 */
export function requireGenuineHolders(
  vault: OpenVault,
  keyring: Keyring,
  removed: ReadonlySet<string> = new Set(),
): void {
  for (const userId of vault.falseKeyHolders)
    if (!removed.has(userId)) throw committedKeysAlarm(vault, keyring, userId);
}

/**
 * Requires that a member may be given more: the vault commits their newest keys, and their
 * invitation has not ended (`PROTOCOL.md` §7.2, §12.4). Load the member anew before.
 *
 * @param vault The vault.
 * @param keyring People's keys.
 * @param userId Cloak id of the member.
 * @throws {CloakInvitationEndedError} when it ended.
 * @throws {CloakApiError} `not_accepted` when they replaced the keys they accepted the vault with.
 * @throws {CloakKeyChangedError} when the vault commits keys this device does not trust for them.
 */
export function requireStandingMember(vault: OpenVault, keyring: Keyring, userId: string): void {
  const committed = vault.state.members.get(userId);
  const newest = keyring.newest(userId);
  if (committed === undefined || newest === undefined)
    throw committedKeysAlarm(vault, keyring, userId);
  if (invitationEnded(vault, keyring, userId))
    throw new CloakInvitationEndedError(vault.id, keyring.nameOf(userId));
  if (newest.keyVersion > committed.keyVersion) throw notAcceptedBy(vault.id, userId);
  if (!equalBytes(keysDigest(newest), committed.keysDigest))
    throw committedKeysAlarm(vault, keyring, userId);
}

/**
 * The refusal of more rights for a member who has not accepted the vault with their current keys, as
 * the server answers.
 *
 * @param vaultId The vault.
 * @param userId Cloak id of the member.
 * @returns What to throw.
 */
export function notAcceptedBy(vaultId: string, userId: string): CloakApiError {
  const detail = 'The member has not accepted the vault with their current keys';
  return new CloakApiError(403, { code: 'not_accepted', detail, vaultId, userId });
}

/**
 * The alarm about somebody whose committed keys are not theirs.
 *
 * @param vault The vault that commits them.
 * @param keyring People's keys.
 * @param userId Their Cloak id.
 * @returns What to throw.
 */
function committedKeysAlarm(
  { state }: OpenVault,
  keyring: Keyring,
  userId: string,
): CloakKeyChangedError {
  const member = keyHolders(state).get(userId)?.at(-1);
  const posed = member && trustedKeys(keyring.trust, userId, member);
  const genuine = keyring.newest(userId);
  return new CloakKeyChangedError(keyring.nameOf(userId), {
    trusted: genuine && fingerprint(genuine),
    served: posed && fingerprint(posed),
    confirmed: true,
  });
}

/**
 * Requires a role before the user is asked for anything or anything is prepared.
 *
 * @param vault The vault.
 * @param role The weakest role that will do.
 * @throws {CloakApiError} `role_required`, as the server answers.
 */
export function requireRole(vault: OpenVault, role: Role): void {
  if (roleIncludes(vault.me.role, role)) return;
  const detail = `This needs the role ${role}`;
  throw new CloakApiError(403, { code: 'role_required', detail, role, vaultId: vault.id });
}
