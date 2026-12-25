import { randomBytes } from '@voirdev/cloak-crypto';
import { describe, expect, it } from 'vitest';
import * as z from 'zod';

import { createMemoryStorage, type CloakStorage } from '../../src/storage/CloakStorage.ts';
import {
  clearUser,
  LocalStateAheadError,
  LocalStateGoneError,
  openLocalState,
  secretKeyRecord,
  userPrefix,
  type LocalState,
  type RecordType,
} from '../../src/storage/LocalState.ts';

const USER = '0192f5a4-7c3e-7b1a-9d2e-5f6a7b8c9d0e';
/** Another user whose id differs only in its last character. */
const OTHER = '0192f5a4-7c3e-7b1a-9d2e-5f6a7b8c9d0f';
const KEY = randomBytes(32);

/** A record of a number. */
const count = (name: string): RecordType<number> => ({ name, shape: z.number() });

/** Opens the records of a user. */
function open(
  storage: CloakStorage,
  { userId = USER, keyVersion = 1, localStateKey = KEY } = {},
): Promise<LocalState> {
  return openLocalState({ storage, userId, keyVersion, localStateKey });
}

/** Writes one number. */
function write(local: LocalState, name: string, value: number): Promise<void> {
  return local.change((records) => records.set(count(name), value));
}

describe('local state', () => {
  it('keeps records across sessions, readable only with the same key', async () => {
    const storage = createMemoryStorage();
    await write(await open(storage), 'a', 7);
    expect(await (await open(storage)).read(count('a'))).toBe(7);
    expect(await (await open(storage)).read(count('b'))).toBeUndefined();
    const stranger = await open(storage, { localStateKey: randomBytes(32) });
    await expect(stranger.read(count('a'))).rejects.toMatchObject({ name: 'CloakCryptoError' });
  });

  it('refuses a record that a store moved to another name, or to another user', async () => {
    const storage = createMemoryStorage();
    const local = await open(storage);
    await write(local, 'a', 7);
    const other = await open(storage, { userId: OTHER });
    await write(other, 'a', 8);
    const [name = ''] = (await storage.keys(userPrefix(USER))).filter((key) => key.endsWith('/a'));
    const sealed = (await storage.get(name)) ?? new Uint8Array();
    await storage.set(name.replace(/a$/, 'b'), sealed);
    await expect(local.read(count('b'))).rejects.toMatchObject({ name: 'CloakCryptoError' });
    await storage.set(name.replace(USER, OTHER), sealed);
    await expect(other.read(count('a'))).rejects.toMatchObject({ name: 'CloakCryptoError' });
  });

  it('refuses a record of another shape', async () => {
    const local = await open(createMemoryStorage());
    await write(local, 'a', 7);
    await expect(local.read({ name: 'a', shape: z.string() })).rejects.toMatchObject({
      code: 'invalid_format',
    });
  });

  it('changes records in turn, so sessions of two tabs lose nothing', async () => {
    const storage = createMemoryStorage();
    const tabs = [await open(storage), await open(storage)] as const;
    await Promise.all(
      Array.from({ length: 20 }, (_, index) =>
        (tabs[index % 2] ?? tabs[0]).change(async (records) => {
          await records.set(count('sum'), ((await records.get(count('sum'))) ?? 0) + 1);
        }),
      ),
    );
    expect(await tabs[0].read(count('sum'))).toBe(20);
  });

  it('deletes one record or everything under a name', async () => {
    const local = await open(createMemoryStorage());
    for (const name of ['v/1/a', 'v/1/b', 'v/10/a']) await write(local, name, 1);
    await local.change((records) => records.delete(count('v/1/a')));
    expect(await local.read(count('v/1/a'))).toBeUndefined();
    await local.change((records) => records.deleteAll('v/1/'));
    expect(await local.read(count('v/1/b'))).toBeUndefined();
    expect(await local.read(count('v/10/a'))).toBe(1);
  });

  it('starts anew at a newer key version, dropping the remembered secret key too', async () => {
    const storage = createMemoryStorage();
    const old = await open(storage);
    await write(old, 'a', 7);
    await old.rememberSecretKey(randomBytes(16));
    const now = await open(storage, { keyVersion: 2 });
    expect(await now.read(count('a'))).toBeUndefined();
    expect(await storage.get(secretKeyRecord(USER))).toBeUndefined();
    // The session with the replaced keys can write nothing back.
    await expect(write(old, 'a', 8)).rejects.toMatchObject({ keysReplaced: true });
    await expect(old.rememberSecretKey(randomBytes(16))).rejects.toBeInstanceOf(
      LocalStateGoneError,
    );
    expect(await storage.get(secretKeyRecord(USER))).toBeUndefined();
  });

  it('refuses a bundle older than the records, and deletes nothing', async () => {
    const storage = createMemoryStorage();
    await write(await open(storage, { keyVersion: 2 }), 'a', 7);
    await expect(open(storage)).rejects.toBeInstanceOf(LocalStateAheadError);
    expect(await (await open(storage, { keyVersion: 2 })).read(count('a'))).toBe(7);
  });

  it('writes nothing back for a user who was forgotten, and touches nobody else', async () => {
    const storage = createMemoryStorage();
    const local = await open(storage);
    const other = await open(storage, { userId: OTHER });
    await write(local, 'a', 7);
    await write(other, 'a', 8);
    await clearUser(storage, USER);
    expect(await storage.keys(userPrefix(USER))).toEqual([]);
    await expect(write(local, 'a', 9)).rejects.toMatchObject({ keysReplaced: false });
    expect(await storage.keys(userPrefix(USER))).toEqual([]);
    expect(await other.read(count('a'))).toBe(8);
  });

  it('fails every read and change once closed', async () => {
    const local = await open(createMemoryStorage());
    await write(local, 'a', 7);
    local.close();
    await expect(local.read(count('a'))).rejects.toMatchObject({ name: 'CloakSessionClosedError' });
    await expect(write(local, 'a', 8)).rejects.toMatchObject({ name: 'CloakSessionClosedError' });
  });

  it('starts anew also after a crash while it dropped the old records', async () => {
    const storage = createMemoryStorage();
    await write(await open(storage), 'a', 7);
    const next = { keyVersion: 2, localStateKey: randomBytes(32) };
    const crashing: CloakStorage = {
      ...storage,
      deletePrefix: () => Promise.reject(new Error('crash')),
    };
    await expect(open(crashing, next)).rejects.toThrow('crash');
    expect(await (await open(storage)).read(count('a'))).toBe(7);
    expect(await (await open(storage, next)).read(count('a'))).toBeUndefined();
    expect((await storage.keys(userPrefix(USER))).filter((name) => name.includes('keys-'))).toEqual(
      [],
    );
  });
});
