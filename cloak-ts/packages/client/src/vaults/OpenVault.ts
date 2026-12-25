import {
  checkSignature,
  equalBytes,
  fromBase64Url,
  keysDigest,
  logHead,
  memberSince,
  membershipAt,
  vaultAcceptanceMessage,
  type Membership,
  type PublicKeys,
  type VaultLogState,
} from '@voirdev/cloak-crypto';

import type { VaultView } from '../api/shapes.ts';
import type { ChangeRequest } from './ChangeRequest.ts';
import type { VerifiedHead } from './vaultRecords.ts';

/** An acceptance of the user's this device verified. */
export interface VerifiedAcceptance {
  /** The user's key version that signed it. */
  readonly keyVersion: number;
  /** The entry it names as the head. */
  readonly logSeq: number;
}

/** A vault whose log this session verified, with the user in it. */
export interface OpenVault {
  /** The vault. */
  readonly id: string;
  /** Its verified log. */
  readonly state: VaultLogState;
  /** What the server said about it, which agrees with the log; the rest is its word. */
  readonly view: VaultView;
  /** The user's membership. */
  readonly me: Membership;
  /**
   * The user's own acceptance that stands in this log, also one signed with keys they have replaced
   * since; absent while they never accepted the vault (`PROTOCOL.md` §9).
   */
  readonly acceptance?: VerifiedAcceptance | undefined;
  /** Whether that acceptance is signed with the user's current keys, so it counts. */
  readonly accepted: boolean;
  /** Cloak ids of members whose committed keys the user found false (`PROTOCOL.md` §9). */
  readonly falseMembers: ReadonlySet<string>;
  /**
   * Cloak ids of whoever may hold the vault's key under keys the user found false: those members, and
   * who was one when the key was last changed or later, until it is changed again (`PROTOCOL.md` §9).
   */
  readonly falseKeyHolders: ReadonlySet<string>;
}

/**
 * Everybody who may hold the vault's key now: its members, and who was one when the key was last
 * changed or later.
 *
 * @param state The verified log.
 * @returns Their Cloak ids, each with the keys committed for them in that time.
 */
export function keyHolders(state: VaultLogState): ReadonlyMap<string, readonly Membership[]> {
  const rotated = lastRotation(state);
  return new Map(
    [...state.history].flatMap(([userId, changes]) => {
      const held = [
        membershipAt(state, userId, rotated),
        ...changes.filter(({ seq }) => seq > rotated).map(({ membership }) => membership),
      ].filter((membership) => membership !== undefined);
      return held.length === 0 ? [] : [[userId, held] as const];
    }),
  );
}

/**
 * When the vault got the key it has.
 *
 * @param state The verified log.
 * @returns The entry's `seq`.
 */
export function lastRotation(state: VaultLogState): number {
  return state.points.findLast(({ kind }) => kind === 'key_rotated')?.seq ?? 1;
}

/**
 * Whether a verified log passes through a head.
 *
 * @param state The log.
 * @param head The head.
 * @returns Whether it has that very entry.
 */
export function passesThrough(state: VaultLogState, head: VerifiedHead): boolean {
  const point = state.points[head.seq - 1];
  return point !== undefined && equalBytes(point.hash, head.hash);
}

/**
 * The acceptance a view carries, when it stands (`PROTOCOL.md` §9): the user signed it over a head of
 * this very log, at which they were a member with the keys that signed it, and have been one since.
 *
 * @param state The verified log.
 * @param view The server's view.
 * @param chain Every key version of the user.
 * @returns It, whichever of the user's key versions signed it; `undefined` when none stands.
 */
export function standingAcceptance(
  state: VaultLogState,
  view: VaultView,
  chain: readonly PublicKeys[],
): VerifiedAcceptance | undefined {
  const { acceptance } = view;
  if (acceptance === undefined) return undefined;
  const { keyVersion, logSeq, signature } = acceptance;
  const keys = chain[keyVersion - 1];
  const point = state.points[logSeq - 1];
  if (keys === undefined || point === undefined) return undefined;
  const { userId } = keys;
  const since = memberSince(state, userId);
  const committed = membershipAt(state, userId, logSeq);
  if (since === undefined || logSeq < since || committed?.keyVersion !== keyVersion)
    return undefined;
  if (!equalBytes(committed.keysDigest, keysDigest(keys))) return undefined;
  const message = vaultAcceptanceMessage({
    userId,
    keyVersion,
    vaultId: state.vaultId,
    logSeq,
    logHeadHash: point.hash,
  });
  if (checkSignature(keys.signingPublicKey, message, signature) !== undefined) return undefined;
  return { keyVersion, logSeq };
}

/**
 * What the server says of a vault once it applied a request of the user's.
 *
 * @param request The request.
 * @param userId The user.
 * @param before What it said before; absent for a new vault.
 * @returns The view; `undefined` when the request ended the user's access.
 */
export function viewAfter(
  { vaultId, state, acceptance }: ChangeRequest,
  userId: string,
  before?: VaultView,
): VaultView | undefined {
  const me = state.members.get(userId);
  const created = state.points[0];
  if (me === undefined || created === undefined || state.deleted) return undefined;
  const { seq, hash, keyVersion } = logHead(state);
  const now = new Date().toISOString();
  const wasMember = (id: string): boolean =>
    before !== undefined && membershipAt(state, id, before.logSeq) !== undefined;
  const unaccepted = [...state.members.keys()].filter(
    (id) => id !== userId && (!wasMember(id) || before?.unacceptedUserIds.includes(id) === true),
  );
  const { keyEnvelope, envelopeUserKeyVersion, ...said } = before ?? {
    createdByUserId: created.authorUserId,
    createdAt: now,
    accepted: false,
  };
  const isSameKey = before?.keyVersion === keyVersion;
  return {
    ...said,
    id: vaultId,
    kind: state.kind,
    deleted: false,
    role: me.role,
    keyVersion,
    logSeq: seq,
    logHeadHash: hash,
    unacceptedUserIds: unaccepted,
    ...(isSameKey && keyEnvelope !== undefined && { keyEnvelope }),
    ...(isSameKey && envelopeUserKeyVersion !== undefined && { envelopeUserKeyVersion }),
    ...(acceptance && {
      accepted: true,
      acceptance: {
        logSeq: acceptance.logSeq,
        keyVersion: acceptance.keyVersion,
        signature: fromBase64Url(acceptance.signature),
        acceptedAt: now,
      },
    }),
  };
}
