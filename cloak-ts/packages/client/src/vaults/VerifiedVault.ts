import {
  addedBy,
  equalBytes,
  keysDigest,
  logHead,
  membershipAt,
  memberSince,
  type Role,
  type VaultKind,
} from '@voirdev/cloak-crypto';

import type { SessionContext } from '../SessionContext.ts';
import { isVouchedFor, personRecord } from '../trust/people.ts';
import type { OpenVault } from './OpenVault.ts';

/** A member of a vault as its verified log shows them. */
export interface VaultMember {
  /**
   * The member's host user id; `undefined` only for a deleted member this device never knew by
   * name (`PROTOCOL.md` §5.0).
   */
  readonly userId: string | undefined;
  /** Their role. */
  readonly role: Role;
  /**
   * Whether the vault commits their newest keys this device knows. When not, they replaced them and
   * this vault does not record it yet, or their invitation has ended with the old ones.
   */
  readonly keysCurrent: boolean;
  /**
   * Whether the server marks the member deleted (`PROTOCOL.md` §5.7). Unsigned: nobody gets the
   * vault key sealed to them again, and an admin should remove them with a rotation.
   */
  readonly deleted: boolean;
  /**
   * Whether a fingerprint the user confirmed showed that these are not this person's keys
   * (`PROTOCOL.md` §9): somebody else poses as them here. Remove them.
   */
  readonly falseKeys: boolean;
  /** Whether they accepted the vault, by the server's word. */
  readonly accepted: boolean;
}

/** Who added the user to a vault, by its signed log. */
export interface VaultInviter {
  /** Their host user id, or their Cloak id when this device cannot name them. */
  readonly userId: string;
  /**
   * Whether their keys are confirmed or vouched for, and they had not replaced them. When not, their
   * name is only the server's word.
   */
  readonly vouched: boolean;
}

/** A vault as this session verified it: every field comes from its signed log. */
export interface VerifiedVault {
  /** The vault. */
  readonly id: string;
  /** `personal`, for its owner alone, or `shared`; it never changes. */
  readonly kind: VaultKind;
  /** The signed-in user's role. */
  readonly role: Role;
  /** Who added the user; absent in a vault they created. */
  readonly addedBy?: VaultInviter | undefined;
  /** Current vault key version. */
  readonly keyVersion: number;
  /** `seq` of the verified head. */
  readonly logSeq: number;
  /** Members by the log. */
  readonly members: readonly VaultMember[];
  /**
   * Whether someone lost access or replaced their keys, and the key is still old (`PROTOCOL.md`
   * §7.4). An admin's client rotates it.
   */
  readonly rotationDue: boolean;
}

/**
 * Describes a verified vault to the application.
 *
 * @param context The session.
 * @param vault The vault.
 * @returns The description.
 */
export async function describeVault(
  { keyring, self, local }: SessionContext,
  vault: OpenVault,
): Promise<VerifiedVault> {
  const { state, me, view } = vault;
  const { seq, keyVersion } = logHead(state);
  const inviter = await inviterOf();
  const members = [...state.members].map(([userId, member]): VaultMember => ({
    userId: keyring.hostIdOf(userId),
    role: member.role,
    keysCurrent: (keyring.newest(userId)?.keyVersion ?? 0) <= member.keyVersion,
    deleted: keyring.isDeleted(userId),
    falseKeys: vault.falseMembers.has(userId),
    accepted: userId === self.userId ? vault.accepted : !view.unacceptedUserIds.includes(userId),
  }));
  return {
    id: vault.id,
    kind: state.kind,
    role: me.role,
    ...(inviter === undefined ? {} : { addedBy: inviter }),
    keyVersion,
    logSeq: seq,
    members,
    rotationDue: state.rotationDue,
  };

  /** Who added the user, and whether their name is more than the server's word (§9). */
  async function inviterOf(): Promise<VaultInviter | undefined> {
    const userId = addedBy(state, self.userId);
    const entry = state.points[(memberSince(state, self.userId) ?? 0) - 1];
    if (userId === undefined || userId === self.userId || entry === undefined) return undefined;
    const person = await local.read(personRecord(userId));
    const trusted = person?.chain[entry.authorKeyVersion - 1];
    const committed = membershipAt(state, userId, entry.seq - 1)?.keysDigest;
    const isRecorded = (state.history.get(userId) ?? []).some(
      ({ seq: at, membership }) =>
        at > entry.seq && (membership?.keyVersion ?? 0) > entry.authorKeyVersion,
    );
    const isReplaced = (keyring.newest(userId)?.keyVersion ?? 0) > entry.authorKeyVersion;
    const vouched =
      person !== undefined &&
      isVouchedFor(person) &&
      trusted !== undefined &&
      committed !== undefined &&
      equalBytes(keysDigest(trusted), committed) &&
      (isRecorded || !isReplaced);
    return { userId: keyring.nameOf(userId), vouched };
  }
}

/**
 * Whether two lists name the same members with the same roles.
 *
 * @param now The members as the log has them.
 * @param shown The members as the user was shown them.
 * @returns Whether nobody was added, removed or given another role.
 */
export function sameMembers(now: readonly VaultMember[], shown: readonly VaultMember[]): boolean {
  const described = (members: readonly VaultMember[]): string =>
    JSON.stringify(members.map(({ userId, role }) => [userId ?? null, role]).sort(byText));
  return described(now) === described(shown);
}

/** Orders values by their JSON. */
function byText(one: unknown, other: unknown): number {
  const [left, right] = [JSON.stringify(one), JSON.stringify(other)];
  return left < right ? -1 : Number(left > right);
}
