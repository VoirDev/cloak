import {
  keysDigest,
  logHead,
  roleIncludes,
  sealEnvelope,
  toBase64Url,
  type PublicKeys,
  type Role,
} from '@voirdev/cloak-crypto';

import { CloakAlreadyMemberError } from '../errors/CloakAlreadyMemberError.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';
import { CloakFingerprintRequiredError } from '../errors/CloakFingerprintRequiredError.ts';
import { CloakNotAMemberError } from '../errors/CloakNotAMemberError.ts';
import type { SessionContext } from '../SessionContext.ts';
import { isVouchedFor } from '../trust/people.ts';
import type { ChangeRequest } from './ChangeRequest.ts';
import { addOwnKeys, changeVault, committedKeys } from './changeVault.ts';
import { invitationEnded } from './invitations.ts';
import type { OpenVault } from './OpenVault.ts';
import {
  notAcceptedBy,
  requireAccepted,
  requireAcceptedBefore,
  requireGenuineHolders,
  requireRole,
  requireStandingMember,
} from './requirements.ts';
import { rotateIfPossible } from './rotateVault.ts';
import { openedBy } from './VaultBook.ts';

/** A role a member can be given; ownership is handed over instead. */
export type MemberRole = Exclude<Role, 'owner'>;

/**
 * Invites a person into a vault, or again when they replaced their keys before accepting
 * (`PROTOCOL.md` §12.4). Any other member with that role stays as they are.
 *
 * @param context The session.
 * @param vaultId The vault.
 * @param hostUserId The person.
 * @param role Their role.
 * @returns The vault afterwards.
 * @throws {CloakAlreadyMemberError} when they have another role there.
 * @throws {CloakFingerprintRequiredError} for someone nothing vouches for.
 */
export async function addMember(
  context: SessionContext,
  vaultId: string,
  hostUserId: string,
  role: MemberRole,
): Promise<OpenVault> {
  const { keyring } = context;
  const userId = keyring.idOf(hostUserId);
  const vault = openedBy(
    await changeVault(
      context,
      vaultId,
      async (now, request) => {
        requireAccepted(now);
        requireRole(now, 'admin');
        requireGenuineHolders(now, keyring);
        const member = now.state.members.get(userId);
        if (member !== undefined) {
          if (member.role !== role)
            throw new CloakAlreadyMemberError(vaultId, hostUserId, member.role);
          if (!invitationEnded(now, keyring, userId)) return;
        }
        const keys = await requireAddable(context, userId, hostUserId);
        if (member !== undefined)
          request.append({ kind: 'member_removed', ...committedKeys(request, userId) });
        await invite(context, request, now, keys, role);
      },
      { people: [userId] },
    ),
  );
  return rotateIfPossible(context, vault);
}

/** The newest keys of a person the user may add: someone vouched for (`PROTOCOL.md` §9). */
async function requireAddable(
  { keyring }: SessionContext,
  userId: string,
  hostUserId: string,
): Promise<PublicKeys> {
  const person = await keyring.pinned(userId);
  const keys = keyring.newest(userId);
  if (keyring.isDeleted(userId)) throw new CloakApiError(410, { code: 'identity_deleted', userId });
  if (keys === undefined) throw new CloakApiError(404, { code: 'identity_required', userId });
  if (!isVouchedFor(person)) throw new CloakFingerprintRequiredError(hostUserId);
  return keys;
}

/** Adds the `member_added` to a request, with every key the person needs (§6.3). */
async function invite(
  context: SessionContext,
  request: ChangeRequest,
  vault: OpenVault,
  keys: PublicKeys,
  role: MemberRole,
): Promise<void> {
  const { userId, keyVersion: userKeyVersion } = keys;
  // Signed first: a user who may not add anyone learns so before any key is asked for.
  const log = request.sign({
    kind: 'member_added',
    keyVersion: logHead(request.state).keyVersion,
    role,
    subjectUserId: userId,
    subjectKeys: keysDigest(keys),
    subjectKeyVersion: userKeyVersion,
  });
  const recipient = { userId, userKeyVersion };
  const keyEnvelopes = [];
  for (const { keyVersion, key } of await context.keys.toHandOn(vault)) {
    const { encryptionPublicKey } = keys;
    const sealed = await sealEnvelope(encryptionPublicKey, vault.id, keyVersion, recipient, key);
    keyEnvelopes.push({ keyVersion, keyEnvelope: toBase64Url(sealed) });
  }
  request.add({ type: 'add_member', keyEnvelopes, log });
}

/**
 * Gives a member another role (`PROTOCOL.md` §12.4). One that takes the right to write away also
 * gives the vault a new key (§7.4).
 *
 * @param context The session.
 * @param vaultId The vault.
 * @param hostUserId The member.
 * @param role Their new role.
 * @returns The vault afterwards.
 * @throws {CloakNotAMemberError} when they are no member.
 * @throws {CloakInvitationEndedError} for a stronger role, when their invitation has ended.
 * @throws {CloakApiError} `not_accepted` for a stronger role, when they replaced their keys since.
 */
export async function setRole(
  context: SessionContext,
  vaultId: string,
  hostUserId: string,
  role: MemberRole,
): Promise<OpenVault> {
  const { keyring, self } = context;
  const userId = keyring.idOf(hostUserId);
  const vault = openedBy(
    await changeVault(
      context,
      vaultId,
      (now, request) => {
        const member = now.state.members.get(userId);
        if (member === undefined) throw new CloakNotAMemberError([hostUserId]);
        if (member.role === role) return;
        const isStronger = roleIncludes(role, member.role);
        if (isStronger) requireAccepted(now);
        else requireAcceptedBefore(now);
        requireRole(now, 'admin');
        requireGenuineHolders(now, keyring);
        if (isStronger) requireStandingMember(now, keyring, userId);
        addOwnKeys(self, request);
        request.append({ kind: 'member_role_set', ...committedKeys(request, userId), role });
      },
      { people: [userId] },
    ),
  );
  return rotateIfPossible(context, vault);
}

/**
 * Makes a member the owner of a vault, and the user an admin, at once (`PROTOCOL.md` §12.3).
 *
 * @param context The session.
 * @param vaultId The vault, the user's own.
 * @param hostUserId The member.
 * @param recoverySeed The user's recovery signing key.
 * @returns The vault afterwards.
 * @throws {CloakFingerprintRequiredError} when the user has not compared their fingerprint in person
 *   on this device.
 * @throws {CloakApiError} `not_accepted` with their `userId` when they have not accepted the vault
 *   with their current keys.
 */
export async function transferOwnership(
  context: SessionContext,
  vaultId: string,
  hostUserId: string,
  recoverySeed: Uint8Array,
): Promise<OpenVault> {
  const { keyring } = context;
  const userId = keyring.idOf(hostUserId);
  return openedBy(
    await changeVault(
      context,
      vaultId,
      async (now, request) => {
        const member = now.state.members.get(userId);
        if (member === undefined) throw new CloakNotAMemberError([hostUserId]);
        // Done before, and its response was lost.
        if (member.role === 'owner' && now.me.role === 'admin') return;
        requireAccepted(now);
        requireRole(now, 'owner');
        requireGenuineHolders(now, keyring);
        const { confirmed } = await keyring.pinned(userId);
        if (!confirmed) throw new CloakFingerprintRequiredError(hostUserId);
        requireStandingMember(now, keyring, userId);
        if (now.view.unacceptedUserIds.includes(userId)) throw notAcceptedBy(vaultId, userId);
        request.append(
          { kind: 'ownership_transferred', ...committedKeys(request, userId) },
          recoverySeed,
        );
      },
      { people: [userId] },
    ),
  );
}
