import {
  CloakCryptoError,
  cloakUserId,
  fingerprint,
  keysDigest,
  equalBytes,
  sameKeys,
  type KeyTrust,
  type MembershipChange,
  type PublicKeys,
} from '@voirdev/cloak-crypto';

import type { UserKeys } from '../api/shapes.ts';
import type { CloakApi } from '../api/transport.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';
import { CloakFingerprintMismatchError } from '../errors/CloakFingerprintMismatchError.ts';
import { CloakKeyChangedError } from '../errors/CloakKeyChangedError.ts';
import { CloakSessionOutdatedError } from '../errors/CloakSessionOutdatedError.ts';
import type { LocalState, Records } from '../storage/LocalState.ts';
import { snapshotRecord, VAULTS, vouchingRecord } from '../vaults/vaultRecords.ts';
import {
  agree,
  atKeyVersion,
  personRecord,
  stopVouching,
  STRANGER,
  type Person,
} from './people.ts';
import { askForKeys, derives, verifiedChain } from './servedKeys.ts';

/** How often a read starts over because another session changed the records meanwhile. */
const READS = 3;

/** A person as this session loaded them. */
interface Loaded {
  /** Verified key versions, from the first; empty for someone without an identity. */
  readonly chain: readonly PublicKeys[];
  /** Chains the user found false. */
  readonly falseChains: readonly (readonly PublicKeys[])[];
}

/**
 * The people a session deals with and the keys it trusts for each (`PROTOCOL.md` §5.2, §9): the
 * first version, which this device pinned if a vault the user accepted or a comparison in person
 * vouches for it, and every later version their signed statements lead to.
 *
 * Loading never pins. Someone who is not pinned is trusted at the version the server serves as their
 * first, for this session only.
 */
export interface Keyring {
  /** What logs and writes are judged by; it knows only people who were loaded. */
  readonly trust: KeyTrust;

  /**
   * Fetches and verifies people's key statements. Everyone is judged also when one raises an alarm,
   * and whoever raised one is asked about again by every load until the server's answer holds.
   *
   * @param userIds Cloak ids; those loaded already are fetched again only with [refresh].
   * @param refresh Whether to learn of newer versions of people loaded already.
   * @throws {CloakKeyChangedError} when the server's keys disagree with what this device trusts.
   * @throws {CloakSessionOutdatedError} when the user's own statements go past this session's keys.
   */
  load(userIds: Iterable<string>, refresh?: boolean): Promise<void>;

  /** The newest verified keys of a loaded person; `undefined` without an identity. */
  newest(userId: string): PublicKeys | undefined;

  /**
   * What this device keeps of a loaded person now, with this session's keys brought up to it: another
   * session may have pinned or confirmed others since they were loaded.
   *
   * @param userId Cloak id of the person.
   * @returns What is kept, through whose keys {@link Keyring.newest} leads.
   * @throws {CloakKeyChangedError} when the server's keys disagree with it.
   */
  pinned(userId: string): Promise<Person>;

  /**
   * The Cloak id of a person the application names, who has that name from then on: also one who is
   * not registered, so no error shows the application a Cloak id for them.
   */
  idOf(hostUserId: string): string;

  /** A person's host user id, when it is known here: it derives their Cloak id. */
  readonly hostIdOf: (userId: string) => string | undefined;

  /** What to call a person before the application: their host user id, or else their Cloak id. */
  nameOf(userId: string): string;

  /**
   * Whether the server marked a loaded person deleted (`PROTOCOL.md` §5.7). The mark is not signed:
   * use it only to do less, such as not sealing vault keys to them.
   */
  isDeleted(userId: string): boolean;

  /** Whether the user found keys with this digest to be false for the person. */
  isFalse(userId: string, digest: Uint8Array): boolean;

  /**
   * Pins people under the lock, a vault vouching for them. Call it only for those whose keys the
   * verified log of an accepted vault commits, or who wrote what stands there.
   *
   * @param records The user's records, under the lock.
   * @param vaultId The vault that vouches.
   * @param userIds Loaded people.
   * @throws {CloakKeyChangedError} when another session pinned other keys for one of them.
   */
  vouch(records: Records, vaultId: string, userIds: Iterable<string>): Promise<void>;

  /**
   * Trusts a person at the keys whose fingerprint the user compared with them in person.
   *
   * @param userId Cloak id of the person.
   * @param code The fingerprint, as typed or scanned.
   * @returns Vaults that commit keys of the person this comparison showed to be false.
   * @throws {CloakCryptoError} `bad_code` when it has not the form of a fingerprint.
   * @throws {CloakFingerprintMismatchError} when it is not on the person's key chain, or when it
   *   contradicts an earlier comparison. Nothing changes.
   * @throws {CloakKeyChangedError} when it is of keys this device trusts and the server serves others.
   */
  confirm(userId: string, code: string): Promise<readonly string[]>;
}

/**
 * Creates the keyring of a signed-in user.
 *
 * @param api HTTP client.
 * @param local The user's records.
 * @param ownChain The user's own verified key versions; the last ones are the opened bundle's.
 * @param ownHostId The user's host user id.
 * @returns The keyring.
 */
export function createKeyring(
  api: CloakApi,
  local: LocalState,
  ownChain: readonly [PublicKeys, ...PublicKeys[]],
  ownHostId: string,
): Keyring {
  const own = ownChain.at(-1) ?? ownChain[0];
  const people = new Map<string, Loaded>([[own.userId, { chain: ownChain, falseChains: [] }]]);
  const hostIds = new Map([[own.userId, ownHostId]]);
  const deleted = new Set<string>();
  /** People whose last answer raised an alarm, so what this session holds of them may be false. */
  const alarmed = new Set<string>();

  /** What to call a person. */
  const nameOf = (userId: string): string => hostIds.get(userId) ?? userId;

  /** The error of keys that disagree with trusted ones. */
  function alarm(
    userId: string,
    trusted: PublicKeys | undefined,
    served: PublicKeys | undefined,
    confirmed: boolean,
  ): CloakKeyChangedError {
    return new CloakKeyChangedError(nameOf(userId), {
      trusted: trusted && fingerprint(trusted),
      served: served && fingerprint(served),
      confirmed,
    });
  }

  /** Takes in how the server names a person: a name must derive their id. */
  function learnName(served: UserKeys, person: Person): void {
    const { userId, hostUserId } = served;
    if (served.deleted) deleted.add(userId);
    else deleted.delete(userId);
    if (hostUserId === undefined) {
      if (!served.deleted) throw new CloakApiError(200, undefined);
      if (person.hostUserId !== undefined) hostIds.set(userId, person.hostUserId);
      return;
    }
    if (!derives(hostUserId, userId)) throw new CloakApiError(200, undefined);
    hostIds.set(userId, hostUserId);
  }

  /** The chain the server serves for a person, verified from their first version. */
  function servedChain(served: UserKeys, person: Person): readonly PublicKeys[] {
    const result = verifiedChain(served);
    if (result.ok) return result.chain;
    const trusted = person.chain[result.keyVersion - 1];
    throw alarm(served.userId, trusted, result.keys, person.confirmed);
  }

  /**
   * Judges a served chain by the one this device kept. A server that hides newer statements would
   * make the device forget that old keys were replaced, so every version kept must still be there.
   */
  function requireKept(userId: string, chain: readonly PublicKeys[], person: Person): void {
    for (const [index, kept] of person.chain.entries()) {
      const served = chain[index];
      if (served === undefined || !sameKeys(kept, served))
        throw alarm(userId, kept, served, person.confirmed);
    }
  }

  /** The user's own chain runs through this session's keys and ends there. */
  function requireOwn(chain: readonly PublicKeys[]): void {
    const mine = chain[own.keyVersion - 1];
    if (mine === undefined || !sameKeys(mine, own)) throw alarm(own.userId, own, mine, false);
    if (chain.length > own.keyVersion) throw new CloakSessionOutdatedError();
  }

  /** Takes in one person's answer, judged by what this device keeps of them now. */
  async function take(
    records: Records,
    userId: string,
    served: UserKeys | undefined,
  ): Promise<void> {
    const record = personRecord(userId);
    const kept = await records.get(record);
    const person = atKeyVersion(kept, own.keyVersion);
    if (served === undefined) {
      // Someone pinned has keys: leaving them out hides statements (`PROTOCOL.md` §9).
      if (person.chain.length > 0 || userId === own.userId)
        throw alarm(userId, person.chain.at(-1), undefined, person.confirmed);
      people.set(userId, { chain: [], falseChains: person.falseChains });
      return;
    }
    learnName(served, person);
    const chain = servedChain(served, person);
    requireKept(userId, chain, person);
    if (userId === own.userId) requireOwn(chain);
    if (kept !== undefined && person.chain.length > 0 && chain.length > person.chain.length)
      await records.set(record, { ...kept, chain });
    people.set(userId, { chain, falseChains: person.falseChains });
  }

  /**
   * Asks about people and judges the answer under the lock. An answer may disagree only because
   * another session learned more after this one asked; then it asks again (§15 rule 3).
   */
  async function judged<T>(
    userIds: readonly string[],
    judge: (records: Records, answers: ReadonlyMap<string, UserKeys>) => Promise<T>,
  ): Promise<T> {
    const lengths = (): Promise<string> =>
      Promise.all(
        userIds.map(async (userId) => {
          const person = await local.read(personRecord(userId));
          return `${String(person?.chain.length ?? 0)}:${String(person?.falseChains.length ?? 0)}`;
        }),
      ).then((known) => known.join());
    for (let attempt = 1; ; attempt += 1) {
      const before = await lengths();
      const answers = await askForKeys(api, userIds);
      try {
        return await local.change((records) => judge(records, answers));
      } catch (error: unknown) {
        const raced = error instanceof CloakKeyChangedError && (await lengths()) !== before;
        if (!raced || attempt === READS) throw error;
      }
    }
  }

  /** Loads people, as {@link Keyring.load}. */
  async function load(userIds: Iterable<string>, refresh = false): Promise<void> {
    const wanted = [...new Set(userIds)].filter(
      (userId) => refresh || !people.has(userId) || alarmed.has(userId),
    );
    if (wanted.length === 0) return;
    await judged(wanted, async (records, answers) => {
      let first: CloakKeyChangedError | undefined;
      for (const userId of wanted) {
        try {
          await take(records, userId, answers.get(userId));
          alarmed.delete(userId);
        } catch (error: unknown) {
          if (!(error instanceof CloakKeyChangedError)) throw error;
          alarmed.add(userId);
          first ??= error;
        }
      }
      if (first !== undefined) throw first;
    });
  }

  /** Every verified chain of a person, the false ones last. */
  function chainsOf(userId: string): readonly (readonly PublicKeys[])[] {
    const person = people.get(userId);
    return person === undefined ? [] : [person.chain, ...person.falseChains];
  }

  return {
    trust: { chainsOf },

    load,

    async pinned(userId) {
      for (;;) {
        const person = atKeyVersion(await local.read(personRecord(userId)), own.keyVersion);
        const known = people.get(userId)?.chain ?? [];
        const isKnown = person.chain.length <= known.length && agree(person.chain, known);
        if (isKnown) return person;
        await load([userId], true);
      }
    },

    newest: (userId) => people.get(userId)?.chain.at(-1),
    idOf(hostUserId) {
      const userId = cloakUserId(hostUserId);
      hostIds.set(userId, hostUserId);
      return userId;
    },
    hostIdOf: (userId) => hostIds.get(userId),
    nameOf,
    isDeleted: (userId) => deleted.has(userId),
    isFalse: (userId, digest) =>
      people
        .get(userId)
        ?.falseChains.some((chain) => chain.some((keys) => equalBytes(keysDigest(keys), digest))) ??
      false,

    async vouch(records, vaultId, userIds) {
      for (const userId of new Set(userIds)) {
        const chain = people.get(userId)?.chain ?? [];
        if (userId === own.userId || chain.length === 0) continue;
        const record = personRecord(userId);
        const person = atKeyVersion(await records.get(record), own.keyVersion);
        if (!agree(person.chain, chain))
          throw alarm(userId, person.chain[0], chain[0], person.confirmed);
        const isVouching = person.vaults.some(({ id }) => id === vaultId);
        if (isVouching && person.chain.length >= chain.length) continue;
        await records.set(record, {
          ...person,
          hostUserId: hostIds.get(userId) ?? person.hostUserId,
          chain: chain.length > person.chain.length ? chain : person.chain,
          vaults: isVouching
            ? person.vaults
            : [...person.vaults, { id: vaultId, keyVersion: own.keyVersion }],
        });
      }
    },

    async confirm(userId, code) {
      const wanted = normalized(code);
      if (!FINGERPRINT.test(wanted))
        throw new CloakCryptoError('bad_code', 'This is no fingerprint');
      return judged([userId], async (records, answers) => {
        const served = answers.get(userId);
        const record = personRecord(userId);
        // Also keys nothing vouches for any more: a comparison may show them to be false.
        const person = (await records.get(record)) ?? STRANGER;
        if (served === undefined) {
          await take(records, userId, undefined);
          throw new CloakApiError(404, { code: 'identity_required', userId });
        }
        learnName(served, person);
        const chain = servedChain(served, person);
        const name = nameOf(userId);
        const isOn = (keys: readonly PublicKeys[]): boolean =>
          keys.some((version) => normalized(fingerprint(version)) === wanted);
        if (!isOn(chain)) {
          // No typo: it is of the keys this device trusts, and the server serves others.
          if (isOn(person.chain)) requireKept(userId, chain, person);
          throw new CloakFingerprintMismatchError(name, false);
        }
        const [first] = chain;
        const [pinned] = person.chain;
        const samePerson = pinned === undefined || (first !== undefined && sameKeys(pinned, first));
        const kept = { ...person, hostUserId: name, chain, confirmed: true };
        if (samePerson) {
          requireKept(userId, chain, person);
          await records.set(record, kept);
          people.set(userId, { chain, falseChains: person.falseChains });
          return [];
        }
        if (person.confirmed) throw new CloakFingerprintMismatchError(name, true);
        const falseChains = [...person.falseChains, person.chain];
        await records.set(record, { ...kept, vaults: [], falseChains });
        const vaultIds: string[] = [];
        for (const name of await local.names(VAULTS)) {
          const vaultId = name.split('/')[1];
          if (vaultId === undefined || name !== snapshotRecord(vaultId).name) continue;
          const history = (await records.get(snapshotRecord(vaultId)))?.history;
          if (history === undefined || !commits(history.get(userId), person.chain)) continue;
          vaultIds.push(vaultId);
          await stopVouching(records, vaultId, history.keys());
          const vouching = await records.get(vouchingRecord(vaultId));
          await records.set(vouchingRecord(vaultId), {
            ...vouching,
            vouches: false,
            heldFalseKeys: true,
          });
        }
        people.set(userId, { chain, falseChains });
        return vaultIds;
      });
    },
  };
}

/** Whether one of a person's memberships is of keys of a chain. */
function commits(changes: readonly MembershipChange[] = [], chain: readonly PublicKeys[]): boolean {
  const digests = chain.map(keysDigest);
  return changes.some(({ membership }) =>
    digests.some((digest) => membership && equalBytes(membership.keysDigest, digest)),
  );
}

/** A fingerprint in the form {@link normalized} gives it. */
const FINGERPRINT = /^[0-9A-HJKMNP-TV-Z]{32}$/;

/**
 * A fingerprint as the user may have typed it, in one form (`PROTOCOL.md` §10). Only ASCII letters are
 * raised: others, such as `ſ`, have an uppercase form among the code's characters too.
 */
function normalized(code: string): string {
  return code
    .replace(/[a-z]/g, (letter) => letter.toUpperCase())
    .replace(/[ -]/g, '')
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1');
}
