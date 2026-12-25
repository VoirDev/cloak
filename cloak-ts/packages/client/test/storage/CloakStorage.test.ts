import { IDBFactory, IDBKeyRange } from 'fake-indexeddb';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { createMemoryStorage } from '../../src/storage/CloakStorage.ts';
import { createIndexedDbStorage } from '../../src/storage/indexedDbStorage.ts';

beforeAll(() => {
  vi.stubGlobal('IDBKeyRange', IDBKeyRange);
});
afterAll(() => {
  vi.unstubAllGlobals();
});

const STORES = [
  ['memory', createMemoryStorage],
  ['IndexedDB', () => createIndexedDbStorage({ indexedDB: new IDBFactory() })],
] as const;

describe.each(STORES)('a store in %s', (_, create) => {
  it('keeps bytes by key, as copies', async () => {
    const storage = create();
    const value = Uint8Array.of(1, 2);
    await storage.set('cloak/a', value);
    value.fill(0);
    const read = await storage.get('cloak/a');
    expect(read).toEqual(Uint8Array.of(1, 2));
    read?.fill(0);
    expect(await storage.get('cloak/a')).toEqual(Uint8Array.of(1, 2));
    await storage.delete('cloak/a');
    await storage.delete('cloak/a');
    expect(await storage.get('cloak/a')).toBeUndefined();
  });

  it('lists and deletes exactly the keys under a prefix', async () => {
    const storage = create();
    for (const key of ['u/1/a', 'u/1/é', 'u/10/a', 'u/1', 'v/1/a'])
      await storage.set(key, new Uint8Array(1));
    expect((await storage.keys('u/1/')).toSorted()).toEqual(['u/1/a', 'u/1/é']);
    await storage.deletePrefix('u/1/');
    expect((await storage.keys('')).toSorted()).toEqual(['u/1', 'u/10/a', 'v/1/a']);
  });

  it('runs work under one name in turn, whichever way it ends, and other names beside it', async () => {
    const storage = create();
    const seen: string[] = [];
    let resolve: () => void = () => undefined;
    const promise = new Promise<void>((done) => {
      resolve = done;
    });
    const first = storage.lock('a', async () => {
      seen.push('first starts');
      await promise;
      seen.push('first fails');
      throw new Error('boom');
    });
    const failed = expect(first).rejects.toThrow('boom');
    const second = storage.lock('a', () => {
      seen.push('second');
      return Promise.resolve(2);
    });
    expect(await storage.lock('b', () => Promise.resolve('beside'))).toBe('beside');
    resolve();
    await failed;
    expect(await second).toBe(2);
    expect(seen).toEqual(['first starts', 'first fails', 'second']);
  });
});

describe('a store in IndexedDB', () => {
  it('is shared by every tab of the origin, with its locks', async () => {
    const indexedDB = new IDBFactory();
    const one = createIndexedDbStorage({ indexedDB });
    const other = createIndexedDbStorage({ indexedDB });
    let count = 0;
    const increment = async (storage: typeof one): Promise<void> => {
      await storage.lock('user', async () => {
        const [value = 0] = (await storage.get('count')) ?? [];
        await storage.set('count', Uint8Array.of(value + 1));
        count += 1;
      });
    };
    await Promise.all(Array.from({ length: 10 }, (_, i) => increment(i % 2 === 0 ? one : other)));
    expect(count).toBe(10);
    expect(await one.get('count')).toEqual(Uint8Array.of(10));
  });

  it('is refused without Web Locks or IndexedDB: nothing replaces them', () => {
    const indexedDB = new IDBFactory();
    vi.stubGlobal('navigator', {});
    expect(() => createIndexedDbStorage({ indexedDB })).toThrow('Web Locks');
    vi.unstubAllGlobals();
    vi.stubGlobal('IDBKeyRange', IDBKeyRange);
    expect(() => createIndexedDbStorage()).toThrow('IndexedDB');
  });
});
