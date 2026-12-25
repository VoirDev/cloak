import { fingerprint, keysDigest, randomBytes } from '@voirdev/cloak-crypto';
import { describe, expect, it } from 'vitest';

import { createApi, type Schemas } from '../../src/api/transport.ts';
import { createMemoryStorage } from '../../src/storage/CloakStorage.ts';
import { openLocalState, type LocalState } from '../../src/storage/LocalState.ts';
import { createKeyring, type Keyring } from '../../src/trust/Keyring.ts';
import { isVouchedFor, personRecord, stopVouching } from '../../src/trust/people.ts';
import { snapshotRecord, vouchingRecord } from '../../src/vaults/vaultRecords.ts';
import { madePerson, servedKeys, type MadePerson } from '../support/people.ts';

type Served = Schemas['BatchGetUserKeysResponse']['items'][number];

const VAULT = '0192f5a3-0000-7aaa-8bbb-0123456789ab';
const OTHER_VAULT = '0192f5a3-0000-7aaa-8bbb-0123456789ac';
const [me, bob, bobLater, impostor] = await Promise.all([
  madePerson('me'),
  madePerson('bob', 2),
  madePerson('bob', 1),
  madePerson('bob', 1),
]);

/** A device of a user, whose server says of people what a test puts in. */
interface TestDevice {
  readonly served: Map<string, Served>;
  readonly local: LocalState;
  /** A new session on the same device. */
  readonly keyring: () => Keyring;
}

/** Creates a device. */
async function device(): Promise<TestDevice> {
  const served = new Map<string, Served>([[me.userId, servedKeys(me)]]);
  const local = await openLocalState({
    storage: createMemoryStorage(),
    userId: me.userId,
    keyVersion: 1,
    localStateKey: randomBytes(32),
  });
  const api = createApi({
    baseUrl: 'http://cloak.test/cloak/v1',
    fetch: async (input, init) => {
      const { userIds } = (await new Request(input, init).json()) as { userIds: string[] };
      const items = userIds.flatMap((userId) => served.get(userId) ?? []);
      const missingUserIds = userIds.filter((userId) => !served.has(userId));
      return Response.json({ items, missingUserIds });
    },
  });
  const [{ keys }] = me.versions;
  return { served, local, keyring: () => createKeyring(api, local, [keys], me.hostUserId) };
}

/** The fingerprint of a key version of a person. */
function codeOf({ versions }: MadePerson, version = versions.length): string {
  const made = versions[version - 1];
  if (made === undefined) throw new RangeError('No such version');
  return fingerprint(made.keys);
}

/** Lets a vault that commits the newest keys served for people vouch for them. */
async function vouch(
  { local }: TestDevice,
  keyring: Keyring,
  vaultId = VAULT,
  people: readonly MadePerson[] = [bob],
): Promise<void> {
  const userIds = people.map(({ userId }) => userId);
  await keyring.load(userIds);
  const members = userIds.map((userId) => {
    const keys = keyring.newest(userId);
    if (keys === undefined) throw new RangeError('Nobody is served');
    const { keyVersion } = keys;
    return [userId, { role: 'editor', keyVersion, keysDigest: keysDigest(keys) }] as const;
  });
  await local.change(async (records) => {
    await records.set(snapshotRecord(vaultId), {
      vaultId,
      kind: 'shared',
      points: [],
      members: new Map(members),
      history: new Map(members.map(([userId, membership]) => [userId, [{ seq: 1, membership }]])),
      checkpoints: [],
      commitments: new Map(),
      rotationDue: false,
      deleted: false,
    });
    await keyring.vouch(records, vaultId, userIds);
  });
}

describe('a keyring', () => {
  it('follows a person’s signed statements, and pins nobody by loading them', async () => {
    const one = await device();
    one.served.set(bob.userId, servedKeys(bob));
    const keyring = one.keyring();
    await keyring.load([bob.userId]);
    const [first, second, third] = bob.versions;
    if (second === undefined || third === undefined) throw new Error('versions');
    expect(keyring.newest(bob.userId)).toEqual(third.keys);
    expect(keyring.hostIdOf(bob.userId)).toBe('bob');
    const { trust } = keyring;
    expect(trust.chainsOf(bob.userId)).toEqual([[first.keys, second.keys, third.keys]]);
    expect(await one.local.read(personRecord(bob.userId))).toBeUndefined();
  });

  it('alarms about other keys for somebody pinned, and keeps what it trusts', async () => {
    const one = await device();
    one.served.set(bob.userId, servedKeys(bob));
    await vouch(one, one.keyring());
    one.served.set(bob.userId, servedKeys(impostor));
    await expect(one.keyring().load([bob.userId])).rejects.toMatchObject({
      name: 'CloakKeyChangedError',
      userId: 'bob',
      trusted: codeOf(bob, 1),
      served: codeOf(impostor, 1),
      confirmed: false,
    });
    one.served.delete(bob.userId);
    await expect(one.keyring().load([bob.userId])).rejects.toMatchObject({
      name: 'CloakKeyChangedError',
      served: undefined,
    });
    expect((await one.local.read(personRecord(bob.userId)))?.chain).toHaveLength(3);
  });

  it('alarms when a newer version is hidden that it saw, and learns of new ones', async () => {
    const one = await device();
    one.served.set(bob.userId, servedKeys(bob, 2));
    const keyring = one.keyring();
    await vouch(one, keyring);
    one.served.set(bob.userId, servedKeys(bob, 3));
    await keyring.load([bob.userId]);
    expect(keyring.newest(bob.userId)?.keyVersion).toBe(2);
    await keyring.load([bob.userId], true);
    expect(keyring.newest(bob.userId)?.keyVersion).toBe(3);
    one.served.set(bob.userId, servedKeys(bob, 2));
    await expect(one.keyring().load([bob.userId])).rejects.toMatchObject({
      name: 'CloakKeyChangedError',
      trusted: codeOf(bob, 3),
    });
  });

  it('refuses statements that do not chain', async () => {
    const one = await device();
    const [first] = servedKeys(bob).versions;
    const [, second] = servedKeys(bobLater).versions;
    if (first === undefined || second === undefined) throw new Error('versions');
    const broken = [
      [first, second],
      [{ ...first, signature: second.signature }],
      servedKeys(bob).versions.slice(1),
      [],
    ];
    for (const versions of broken) {
      one.served.set(bob.userId, { ...servedKeys(bob), versions });
      await expect(one.keyring().load([bob.userId])).rejects.toMatchObject({
        name: 'CloakKeyChangedError',
      });
    }
  });

  it('takes no name that does not derive the id, and none left out but for the deleted', async () => {
    const one = await device();
    const refused = { code: 'unexpected_response' };
    one.served.set(bob.userId, { ...servedKeys(bob), hostUserId: 'eve' });
    await expect(one.keyring().load([bob.userId])).rejects.toMatchObject(refused);
    const { userId, deleted, versions } = servedKeys(bob);
    const nameless = { userId, deleted, versions };
    one.served.set(bob.userId, nameless);
    await expect(one.keyring().load([bob.userId])).rejects.toMatchObject(refused);
    one.served.set(bob.userId, { ...nameless, deleted: true });
    const keyring = one.keyring();
    await keyring.load([bob.userId]);
    expect(keyring.isDeleted(bob.userId)).toBe(true);
    expect(keyring.nameOf(bob.userId)).toBe(bob.userId);
  });

  it('ends the session when the user replaced their own keys', async () => {
    const one = await device();
    const [mine] = me.versions;
    const [, next] = (await madePerson('me', 1)).versions;
    if (next === undefined) throw new Error('versions');
    // Another first version is an alarm; the user's own, gone on, is news.
    one.served.set(me.userId, servedKeys(await madePerson('me')));
    await expect(one.keyring().load([me.userId], true)).rejects.toMatchObject({
      name: 'CloakKeyChangedError',
      trusted: fingerprint(mine.keys),
    });
  });

  it('lets a pin go with the last vault that vouched for it, unless compared in person', async () => {
    const one = await device();
    one.served.set(bob.userId, servedKeys(bob));
    const keyring = one.keyring();
    await vouch(one, keyring);
    await vouch(one, keyring, OTHER_VAULT);
    const drop = (vaultId: string): Promise<void> =>
      one.local.change((records) => stopVouching(records, vaultId, [bob.userId]));
    await drop(VAULT);
    expect(await one.local.read(personRecord(bob.userId))).toMatchObject({
      vaults: [{ id: OTHER_VAULT, keyVersion: 1 }],
    });
    await drop(OTHER_VAULT);
    expect((await one.keyring().pinned(bob.userId)).chain).toEqual([]);

    await vouch(one, keyring);
    await keyring.confirm(bob.userId, codeOf(bob));
    await drop(VAULT);
    const person = await one.local.read(personRecord(bob.userId));
    expect(person !== undefined && isVouchedFor(person)).toBe(true);
  });

  it('confirms a fingerprint of any version, however it is typed', async () => {
    const one = await device();
    one.served.set(bob.userId, servedKeys(bob));
    const typed = codeOf(bob, 1).toLowerCase().replaceAll('-', ' ').replaceAll('0', 'o');
    expect(await one.keyring().confirm(bob.userId, typed)).toEqual([]);
    expect(await one.local.read(personRecord(bob.userId))).toMatchObject({ confirmed: true });
    const other = await device();
    other.served.set(bob.userId, servedKeys(bob));
    await expect(other.keyring().confirm(bob.userId, codeOf(impostor))).rejects.toMatchObject({
      name: 'CloakFingerprintMismatchError',
    });
    expect(await other.local.read(personRecord(bob.userId))).toBeUndefined();
  });

  it('shows false keys by a comparison, and stops the vaults that hold them from vouching', async () => {
    const one = await device();
    // The server passed an impostor off as Bob, and an accepted vault holds their keys.
    one.served.set(bob.userId, servedKeys(impostor));
    await vouch(one, one.keyring());
    one.served.set(bob.userId, servedKeys(bob));
    const keyring = one.keyring();
    expect(await keyring.confirm(bob.userId, codeOf(bob))).toEqual([VAULT]);
    const [{ keys: falseKeys }] = impostor.versions;
    expect(keyring.isFalse(bob.userId, keysDigest(falseKeys))).toBe(true);
    expect(keyring.isFalse(bob.userId, keysDigest(bob.versions[0].keys))).toBe(false);
    // Kept, so the log that commits them can still be read, to remove them.
    expect(keyring.trust.chainsOf(bob.userId)).toContainEqual(
      impostor.versions.map(({ keys }) => keys),
    );
    expect(await one.local.read(vouchingRecord(VAULT))).toEqual({
      vouches: false,
      heldFalseKeys: true,
    });
    // Once compared, the server cannot turn it round.
    one.served.set(bob.userId, servedKeys(impostor));
    await expect(one.keyring().confirm(bob.userId, codeOf(impostor))).rejects.toMatchObject({
      name: 'CloakFingerprintMismatchError',
    });
  });

  it('shows everybody false in one vault, one comparison after the other', async () => {
    const one = await device();
    const carol = await madePerson('carol');
    const other = await madePerson('carol');
    one.served.set(bob.userId, servedKeys(impostor));
    one.served.set(carol.userId, servedKeys(other));
    await vouch(one, one.keyring(), VAULT, [bob, carol]);
    one.served.set(bob.userId, servedKeys(bob));
    one.served.set(carol.userId, servedKeys(carol));
    const keyring = one.keyring();
    expect(await keyring.confirm(bob.userId, codeOf(bob))).toEqual([VAULT]);
    expect(await keyring.confirm(carol.userId, codeOf(carol))).toEqual([VAULT]);
    expect(keyring.isFalse(carol.userId, keysDigest(other.versions[0].keys))).toBe(true);
  });

  it('goes on alarming until the answer holds, and judges the others meanwhile', async () => {
    const one = await device();
    const carol = await madePerson('carol', 1);
    one.served.set(bob.userId, servedKeys(impostor));
    one.served.set(carol.userId, servedKeys(carol, 1));
    const tab = one.keyring();
    await tab.load([bob.userId, carol.userId]);
    // Another tab gets the truth and compares it in person; this one is still lied to.
    one.served.set(bob.userId, servedKeys(bob));
    await one.keyring().confirm(bob.userId, codeOf(bob));
    one.served.set(bob.userId, servedKeys(impostor));
    one.served.set(carol.userId, servedKeys(carol));
    const alarm = { name: 'CloakKeyChangedError', trusted: codeOf(bob, 1), confirmed: true };
    await expect(tab.load([bob.userId, carol.userId], true)).rejects.toMatchObject(alarm);
    expect(tab.newest(carol.userId)?.keyVersion).toBe(2);
    await expect(tab.load([bob.userId])).rejects.toMatchObject(alarm);
    await expect(tab.pinned(bob.userId)).rejects.toMatchObject(alarm);
    one.served.set(bob.userId, servedKeys(bob));
    await tab.load([bob.userId]);
    expect(tab.newest(bob.userId)?.keyVersion).toBe(3);
  });

  it('brings its keys up to what another session pinned since', async () => {
    const one = await device();
    one.served.set(bob.userId, servedKeys(impostor));
    const tab = one.keyring();
    await tab.load([bob.userId]);
    one.served.set(bob.userId, servedKeys(bob));
    await one.keyring().confirm(bob.userId, codeOf(bob));
    expect((await tab.pinned(bob.userId)).confirmed).toBe(true);
    expect(tab.newest(bob.userId)).toEqual(bob.versions.at(-1)?.keys);
  });

  it('takes the right fingerprint for no typo when the server serves other keys', async () => {
    const one = await device();
    one.served.set(bob.userId, servedKeys(bob));
    await one.keyring().confirm(bob.userId, codeOf(bob));
    for (const lie of [servedKeys(impostor), servedKeys(bob, 1)]) {
      one.served.set(bob.userId, lie);
      await expect(one.keyring().confirm(bob.userId, codeOf(bob))).rejects.toMatchObject({
        name: 'CloakKeyChangedError',
        kind: 'attack_possible',
      });
    }
  });

  it('reads a fingerprint as the other codes are read', async () => {
    const one = await device();
    one.served.set(bob.userId, servedKeys(bob));
    const code = codeOf(bob);
    for (const typed of ['', code.slice(1), `${code}0`, `${code}\n`, code.replace(/^./, '\u017f')])
      await expect(one.keyring().confirm(bob.userId, typed)).rejects.toMatchObject({
        name: 'CloakCryptoError',
        code: 'bad_code',
      });
  });

  it('asks again when another session learned more after it asked', async () => {
    const one = await device();
    one.served.set(bob.userId, servedKeys(bob, 2));
    await vouch(one, one.keyring());
    let isFirst = true;
    const late = one.local;
    const racing: LocalState = {
      ...late,
      change: async (work) => {
        if (isFirst) {
          // Between the answer and the lock, another tab sees version 3.
          isFirst = false;
          one.served.set(bob.userId, servedKeys(bob, 3));
          await one.keyring().load([bob.userId]);
        }
        return late.change(work);
      },
    };
    const api = createApi({
      baseUrl: 'http://cloak.test/cloak/v1',
      fetch: () =>
        Promise.resolve(Response.json({ items: [one.served.get(bob.userId)], missingUserIds: [] })),
    });
    const keyring = createKeyring(api, racing, [me.versions[0].keys], 'me');
    await keyring.load([bob.userId]);
    expect(keyring.newest(bob.userId)?.keyVersion).toBe(3);
  });
});
