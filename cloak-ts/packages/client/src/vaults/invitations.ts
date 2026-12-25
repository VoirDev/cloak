import { memberSince } from '@voirdev/cloak-crypto';

import type { Keyring } from '../trust/Keyring.ts';
import type { OpenVault } from './OpenVault.ts';

/**
 * Whether a member's invitation ended because they replaced their keys (`PROTOCOL.md` §12.4). That
 * they did not accept is the server's word, unless the log shows that they did: only who accepted
 * signs anything in it.
 *
 * @param vault The verified vault.
 * @param keyring People's keys.
 * @param userId Cloak id of the member.
 * @returns Whether it did; `false` when they accepted, or still may.
 */
export function invitationEnded(
  { state, view }: OpenVault,
  keyring: Keyring,
  userId: string,
): boolean {
  const member = state.members.get(userId);
  const since = memberSince(state, userId);
  if (member === undefined || since === undefined) return false;
  if (!view.unacceptedUserIds.includes(userId)) return false;
  const hasActed = state.points.some(
    ({ seq, authorUserId }) => authorUserId === userId && seq >= since,
  );
  return !hasActed && (keyring.newest(userId)?.keyVersion ?? 0) > member.keyVersion;
}
