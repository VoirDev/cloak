import type { CloakStorage } from './CloakStorage.ts';

/** Options of {@link createIndexedDbStorage}. */
export interface IndexedDbStorageOptions {
  /** Database name; `cloak` by default. Use another name to keep apps on one origin apart. */
  readonly databaseName?: string | undefined;
  /** IndexedDB factory; the global `indexedDB` by default. */
  readonly indexedDB?: IDBFactory | undefined;
}

/** The only object store; keys are the record keys, values the raw bytes. */
const STORE = 'records';

/**
 * Creates a store in the browser's IndexedDB. It persists across reloads and is shared by every
 * tab of the origin, which take turns through the browser's Web Locks.
 *
 * @param options Database name and factory.
 * @returns The store; the database opens on first use.
 * @throws {Error} without IndexedDB or Web Locks, which browsers offer only in a secure context.
 *   There is no fallback that would let tabs overwrite each other.
 */
export function createIndexedDbStorage(options: IndexedDbStorageOptions = {}): CloakStorage {
  const name = options.databaseName ?? 'cloak';
  const factory = options.indexedDB ?? (globalThis as Partial<Pick<Window, 'indexedDB'>>).indexedDB;
  const { locks } = globalThis.navigator as Partial<Pick<Navigator, 'locks'>>;
  if (factory === undefined || locks === undefined)
    throw new Error('Cloak needs IndexedDB and Web Locks, which need HTTPS or localhost');
  const databases = factory;
  let database: Promise<IDBDatabase> | undefined;

  /** Opens the database once, creating its store on first use. */
  function open(): Promise<IDBDatabase> {
    database ??= new Promise<IDBDatabase>((resolve, reject) => {
      const request = databases.open(name, 1);
      request.onupgradeneeded = () => {
        request.result.createObjectStore(STORE);
      };
      request.onsuccess = () => {
        resolve(request.result);
      };
      request.onerror = () => {
        reject(request.error ?? new Error(`Cannot open IndexedDB database ${name}`));
      };
    }).catch((error: unknown) => {
      // Let a later call retry instead of failing forever.
      database = undefined;
      throw error;
    });
    return database;
  }

  /** Runs one request in its own transaction and resolves when the transaction commits. */
  async function run<T>(
    mode: IDBTransactionMode,
    action: (store: IDBObjectStore) => IDBRequest<T>,
  ): Promise<T> {
    const db = await open();
    return new Promise<T>((resolve, reject) => {
      const transaction = db.transaction(STORE, mode);
      const request = action(transaction.objectStore(STORE));
      transaction.oncomplete = () => {
        resolve(request.result);
      };
      transaction.onerror = () => {
        reject(transaction.error ?? new Error('IndexedDB transaction failed'));
      };
      transaction.onabort = () => {
        reject(transaction.error ?? new Error('IndexedDB transaction aborted'));
      };
    });
  }

  return {
    async get(key) {
      const value: unknown = await run('readonly', (store) => store.get(key));
      return value instanceof Uint8Array ? value : undefined;
    },
    async set(key, value) {
      await run('readwrite', (store) => store.put(value.slice(), key));
    },
    async delete(key) {
      await run('readwrite', (store) => store.delete(key));
    },
    async deletePrefix(prefix) {
      // Every key with the prefix sorts between the prefix and the prefix followed by the
      // highest code unit, so one key range covers exactly them.
      await run('readwrite', (store) =>
        store.delete(IDBKeyRange.bound(prefix, `${prefix}\uffff`, false, true)),
      );
    },
    async keys(prefix) {
      // The same key range as deletePrefix: exactly the keys with the prefix.
      const keys = await run('readonly', (store) =>
        store.getAllKeys(IDBKeyRange.bound(prefix, `${prefix}\uffff`, false, true)),
      );
      return keys.filter((key): key is string => typeof key === 'string');
    },
    async lock(lockName, work) {
      return await locks.request(`${name}:${lockName}`, work);
    },
  };
}
