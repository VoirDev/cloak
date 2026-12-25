import type { LocalState, Records } from './LocalState.ts';

/** Where records of a vault are kept: on the device, or for the session alone. */
export type RecordStore = Pick<LocalState, 'read' | 'change'>;

/**
 * Creates records that start as the device's and whose changes end with the session. What a vault
 * shows that the user has not accepted with their current keys is held against what the device knew
 * and against itself while the session lasts, and never reaches the device (`PROTOCOL.md` §9).
 *
 * @param device The device's records.
 * @returns The records. Deleting some brings back what the device keeps of them.
 */
export function createSessionRecords(device: Pick<LocalState, 'read'>): RecordStore {
  const values = new Map<string, unknown>();
  let last: Promise<unknown> = Promise.resolve();
  const records: Records = {
    // Every name has one shape, and only `set` puts values here.
    get: async (record) =>
      values.has(record.name)
        ? (values.get(record.name) as Awaited<ReturnType<typeof device.read<never>>>)
        : device.read(record),
    set: ({ name }, value) => {
      values.set(name, value);
      return Promise.resolve();
    },
    delete: ({ name }) => {
      values.delete(name);
      return Promise.resolve();
    },
    deleteAll: (prefix) => {
      for (const name of [...values.keys()]) if (name.startsWith(prefix)) values.delete(name);
      return Promise.resolve();
    },
  };
  return {
    read: (record) => records.get(record),
    change: <T>(work: (records: Records) => Promise<T>): Promise<T> => {
      const running = last.then(() => work(records));
      last = running.catch(() => undefined);
      return running;
    },
  };
}
