import { sameKeys, type PublicKeys } from '@voirdev/cloak-crypto';
import * as z from 'zod';

import type { Records, RecordType } from '../storage/LocalState.ts';
import { storedBytes, storedCount } from '../storage/recordShapes.ts';

/** A vault that vouches for a person (`PROTOCOL.md` §9). */
export interface Voucher {
  /** The vault. */
  readonly id: string;
  /** The user's key version that signed its acceptance; replaced keys vouch for nobody (§15). */
  readonly keyVersion: number;
}

/** What this device keeps about a person whose keys it trusts, or found false (`PROTOCOL.md` §9). */
export interface Person {
  /** Their host user id, checked to derive their Cloak id. */
  readonly hostUserId?: string | undefined;
  /**
   * The verified chain of their key versions, from the first one, which is pinned, to the newest one
   * this device saw; empty when they never were pinned. It counts only while something vouches for
   * it: read it through {@link atKeyVersion}.
   */
  readonly chain: readonly PublicKeys[];
  /** Whether the user compared their fingerprint in person. */
  readonly confirmed: boolean;
  /** Vaults that vouch for them; each only at the key version whose acceptance it was. */
  readonly vaults: readonly Voucher[];
  /** Chains a confirmed fingerprint showed to be false, kept to read the logs that commit them. */
  readonly falseChains: readonly (readonly PublicKeys[])[];
}

/** Someone this device knows nothing about. */
export const STRANGER: Person = { chain: [], confirmed: false, vaults: [], falseChains: [] };

/** A key version. */
const publicKeys: z.ZodType<PublicKeys> = z.object({
  userId: z.string(),
  keyVersion: storedCount,
  cryptoSuite: storedCount,
  encryptionPublicKey: storedBytes,
  signingPublicKey: storedBytes,
  recoverySigningPublicKey: storedBytes,
});

/** Start of the names of people's records; the rest is their Cloak id. */
export const PEOPLE = 'people/';

/** The record of a person, by Cloak id. */
export function personRecord(userId: string): RecordType<Person> {
  return {
    name: `${PEOPLE}${userId}`,
    shape: z.object({
      hostUserId: z.string().optional(),
      chain: z.array(publicKeys),
      confirmed: z.boolean(),
      vaults: z.array(z.object({ id: z.string(), keyVersion: storedCount })),
      falseChains: z.array(z.array(publicKeys)),
    }),
  };
}

/**
 * What a kept person counts for at the user's current key version (`PROTOCOL.md` §15): vaults
 * accepted with replaced keys vouch for nobody, and a pin that came from them alone goes with them.
 *
 * @param person The record, if there is one.
 * @param keyVersion The user's current key version.
 * @returns The person as this session trusts them.
 */
export function atKeyVersion(person: Person | undefined, keyVersion: number): Person {
  if (person === undefined) return STRANGER;
  const current = {
    ...person,
    vaults: person.vaults.filter((vault) => vault.keyVersion === keyVersion),
  };
  return isVouchedFor(current) ? current : { ...current, chain: [] };
}

/**
 * Whether the user may add a person: they compared the fingerprint, or a vault vouches.
 *
 * @param person The person.
 * @returns Whether their pin is vouched for.
 */
export function isVouchedFor(person: Person): boolean {
  return person.confirmed || person.vaults.length > 0;
}

/**
 * Whether two chains are of the same keys: one runs through the start of the other.
 *
 * @param one A chain.
 * @param other Another one.
 * @returns Whether they agree on every version both have.
 */
export function agree(one: readonly PublicKeys[], other: readonly PublicKeys[]): boolean {
  return one.every((keys, index) => {
    const same = other[index];
    return same === undefined || sameKeys(keys, same);
  });
}

/**
 * Stops a vault from vouching for people. A pin that came from that vault alone no longer counts, and
 * its keys stay in the record: a later comparison may still show them to be false (`PROTOCOL.md` §15).
 *
 * @param records The user's records, under the lock.
 * @param vaultId The vault.
 * @param userIds People it may have vouched for.
 */
export async function stopVouching(
  records: Records,
  vaultId: string,
  userIds: Iterable<string>,
): Promise<void> {
  for (const userId of userIds) {
    const record = personRecord(userId);
    const person = await records.get(record);
    if (person?.vaults.some(({ id }) => id === vaultId) !== true) continue;
    const vaults = person.vaults.filter(({ id }) => id !== vaultId);
    await records.set(record, { ...person, vaults });
  }
}
