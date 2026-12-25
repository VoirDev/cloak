import { keysDigest, type PublicKeys } from '../identity/publicKeys.ts';
import { equalBytes } from '../primitives/bytes.ts';

/** What a reader knows of people's keys when it judges a log or a write (`PROTOCOL.md` §5.2, §9). */
export interface KeyTrust {
  /**
   * The key chains the reader trusts for a user: each holds consecutive versions, oldest first, whose
   * key statements it verified. There is at most one, but for someone a fingerprint showed to be
   * another person than a vault says: the history of that vault is judged by the false chain too.
   */
  readonly chainsOf: (userId: string) => readonly (readonly PublicKeys[])[];
}

/** One key version of a user, as a log commits it. */
export interface CommittedKeys {
  /** The identity key version. */
  readonly keyVersion: number;
  /** Its `keysDigest`. */
  readonly keysDigest: Uint8Array;
}

/**
 * The trusted keys of a user's key version, whatever a log says about it.
 *
 * @param trust What the reader knows.
 * @param userId The user.
 * @param keyVersion Their key version.
 * @returns The keys, one for each chain that has the version.
 */
export function keysOfVersion(
  trust: KeyTrust,
  userId: string,
  keyVersion: number,
): readonly PublicKeys[] {
  return trust
    .chainsOf(userId)
    .flat()
    .filter((keys) => keys.userId === userId && keys.keyVersion === keyVersion);
}

/**
 * The trusted keys a log commits.
 *
 * @param trust What the reader knows.
 * @param userId The user.
 * @param committed The version and digest the log names.
 * @returns The keys, or `undefined` when the reader trusts none with that digest.
 */
export function trustedKeys(
  trust: KeyTrust,
  userId: string,
  committed: CommittedKeys,
): PublicKeys | undefined {
  return keysOfVersion(trust, userId, committed.keyVersion).find((keys) =>
    equalBytes(keysDigest(keys), committed.keysDigest),
  );
}

/**
 * Whether two committed versions are on one trusted key chain.
 *
 * @param trust What the reader knows.
 * @param userId The user.
 * @param a One version.
 * @param b Another version.
 * @returns Whether some chain holds both.
 */
export function areOnOneChain(
  trust: KeyTrust,
  userId: string,
  a: CommittedKeys,
  b: CommittedKeys,
): boolean {
  return trust.chainsOf(userId).some((chain) => {
    const one: KeyTrust = { chainsOf: () => [chain] };
    return trustedKeys(one, userId, a) !== undefined && trustedKeys(one, userId, b) !== undefined;
  });
}
