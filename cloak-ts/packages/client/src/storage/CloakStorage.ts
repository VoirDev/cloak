/**
 * Where a client keeps what it must remember between sessions (`PROTOCOL.md` §15): the keys it
 * pinned, the logs and sections it verified and, when the app opts in, the device's secret key.
 *
 * It is a plain store of bytes by key; the client owns every key and value format. Records other
 * than the secret key are encrypted and bound to their key, so the store needs no trust beyond
 * keeping what it was given. Keys start with `cloak/`; one store may hold several users.
 *
 * Use {@link createIndexedDbStorage} in browsers, or implement this over the platform's own
 * storage, such as a file or the keychain.
 */
export interface CloakStorage {
  /**
   * Reads a value.
   *
   * @param key Record key.
   * @returns The value, or `undefined` when there is none: a copy the caller owns, since the
   *   client overwrites a secret key it read with zeros once it is done with it.
   */
  get(key: string): Promise<Uint8Array | undefined>;

  /**
   * Writes a value, replacing any earlier one.
   *
   * @param key Record key.
   * @param value Value to keep.
   */
  set(key: string, value: Uint8Array): Promise<void>;

  /**
   * Deletes a value; deleting a missing key does nothing.
   *
   * @param key Record key.
   */
  delete(key: string): Promise<void>;

  /**
   * Deletes every value whose key starts with a prefix. The client always passes a prefix ending
   * in `/`, so a key that merely shares its first characters with another is never touched.
   *
   * @param prefix Key prefix, ending in `/`.
   */
  deletePrefix(prefix: string): Promise<void>;

  /**
   * Lists the keys of every value whose key starts with a prefix, in any order. A key left out is a
   * record the client does not find again; the prefix always ends in `/`.
   *
   * @param prefix Key prefix, ending in `/`.
   * @returns The keys.
   */
  keys(prefix: string): Promise<string[]>;

  /**
   * Runs [work] while nobody else holds the lock of [name], in any tab or process that shares the
   * store, and releases it when the work ends, fails, or its tab or process dies. The client takes
   * it for a moment whenever it changes records, so no session overwrites what another has seen; it
   * never asks for a lock inside the work of another. A queue in memory is enough when one process
   * uses the store; a file shared between processes needs a file lock.
   *
   * @param name Name of the lock.
   * @param work What to do under it.
   * @returns What the work returns.
   */
  lock<T>(name: string, work: () => Promise<T>): Promise<T>;
}

/**
 * Creates a store that forgets everything when the page or process ends. Pins and versions then
 * protect only within one run, so use it for tests and short-lived scripts only.
 *
 * @returns An in-memory store.
 */
export function createMemoryStorage(): CloakStorage {
  const records = new Map<string, Uint8Array>();
  return {
    get: (key) => Promise.resolve(records.get(key)?.slice()),
    set: (key, value) => {
      records.set(key, value.slice());
      return Promise.resolve();
    },
    delete: (key) => {
      records.delete(key);
      return Promise.resolve();
    },
    deletePrefix: (prefix) => {
      for (const key of [...records.keys()]) if (key.startsWith(prefix)) records.delete(key);
      return Promise.resolve();
    },
    keys: (prefix) => Promise.resolve([...records.keys()].filter((key) => key.startsWith(prefix))),
    lock: createLockQueue(),
  };
}

/** Locks for sessions of one process: work under one name runs in the order it was asked for. */
function createLockQueue(): CloakStorage['lock'] {
  const last = new Map<string, Promise<unknown>>();
  return <T>(name: string, work: () => Promise<T>): Promise<T> => {
    const previous = last.get(name) ?? Promise.resolve();
    const running = previous.then(work);
    // The next one waits for this one's end, whichever way it ends.
    const ended = running.then(
      () => undefined,
      () => undefined,
    );
    last.set(name, ended);
    void ended.then(() => {
      if (last.get(name) === ended) last.delete(name);
    });
    return running;
  };
}
