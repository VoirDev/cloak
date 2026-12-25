import {
  CloakCryptoError,
  deriveLocalRecordKey,
  openLocalRecord,
  sealLocalRecord,
} from '@voirdev/cloak-crypto';
import * as z from 'zod';

import { CloakSessionClosedError } from '../errors/CloakSessionClosedError.ts';
import type { CloakStorage } from './CloakStorage.ts';
import { storedCount } from './recordShapes.ts';

/** A kind of record: its name below the user's records, and its shape as JSON. */
export interface RecordType<T> {
  /** Name, unique among the user's records. */
  readonly name: string;
  /** The value's shape; what is stored is its encoded form. */
  readonly shape: z.ZodType<T>;
}

/** The user's records while the lock is held. */
export interface Records {
  /** Reads a record, if there is one. */
  get<T>(record: RecordType<T>): Promise<T | undefined>;
  /** Writes a record. */
  set<T>(record: RecordType<T>, value: T): Promise<void>;
  /** Deletes a record, if there is one. */
  delete(record: Pick<RecordType<unknown>, 'name'>): Promise<void>;
  /** Deletes every record whose name starts with [prefix], which ends in `/`. */
  deleteAll(prefix: string): Promise<void>;
}

/**
 * What one signed-in user keeps on this device (`PROTOCOL.md` §15). Every record is encrypted and
 * bound to its name, so the store can neither read, forge nor move one; it can delete one, which
 * resets it to unseen, or put back an older copy. Sessions in other tabs share the records, so they
 * change only through {@link LocalState.change}.
 */
export interface LocalState {
  /**
   * Reads a record outside the lock, such as before asking the server (§15 rule 3).
   *
   * @param record The record.
   * @returns Its value, if there is one.
   */
  read<T>(record: RecordType<T>): Promise<T | undefined>;

  /**
   * Changes records under the user's lock. The work reads the records it changes as they are now
   * and never waits for the server or the user.
   *
   * @param work What to do.
   * @returns What the work returns.
   * @throws {LocalStateGoneError} when the store no longer holds this session's records; nothing
   *   was changed then.
   */
  change<T>(work: (records: Records) => Promise<T>): Promise<T>;

  /**
   * Remembers the user's secret key on this device, or forgets it.
   *
   * @param secretKey The key, `undefined` to forget it.
   * @throws {LocalStateGoneError} as {@link LocalState.change}.
   */
  rememberSecretKey(secretKey: Uint8Array | undefined): Promise<void>;

  /**
   * Lists the names of records that start with [prefix].
   *
   * @param prefix The start, ending in `/`.
   * @returns The names, in any order.
   */
  names(prefix: string): Promise<readonly string[]>;

  /** Deletes everything the device keeps for the user, the secret key included. */
  clear(): Promise<void>;

  /** Wipes the key of the records. Later reads and changes fail. */
  close(): void;
}

/**
 * The user's records are gone or under another key version: another session replaced the keys,
 * deleted the account or forgot the user (`PROTOCOL.md` §15 rule 4).
 */
export class LocalStateGoneError extends Error {
  /** Whether the records now belong to another key version, rather than being gone. */
  readonly keysReplaced: boolean;

  /** @param keysReplaced Whether the records belong to another key version. */
  constructor(keysReplaced: boolean) {
    super('Another session took over or dropped the records of this user');
    this.name = 'LocalStateGoneError';
    this.keysReplaced = keysReplaced;
  }
}

/** The device's records belong to a newer key version than the bundle the server gave (§15). */
export class LocalStateAheadError extends Error {
  /** Key version of the records. */
  readonly keyVersion: number;

  /** @param keyVersion Key version of the records. */
  constructor(keyVersion: number) {
    super(`This device already saw key version ${String(keyVersion)} of the user`);
    this.name = 'LocalStateAheadError';
    this.keyVersion = keyVersion;
  }
}

/** Whose records to open, and with what. */
export interface LocalStateOptions {
  /** Where records live. */
  readonly storage: CloakStorage;
  /** The signed-in user. */
  readonly userId: string;
  /** Key version of the bundle the user opened. */
  readonly keyVersion: number;
  /** `localStateKey` from that bundle. */
  readonly localStateKey: Uint8Array;
}

/** The key version a user's records belong to. It is kept as is, since it says which key to use. */
const ownerShape = z.object({ keyVersion: storedCount });

/**
 * Key prefix of everything a device keeps for a user, the secret key included.
 *
 * @param userId The user.
 * @returns The prefix, ending in `/`.
 */
export function userPrefix(userId: string): string {
  return `cloak/v1/${userId}/`;
}

/**
 * Key of the record holding a user's secret key. It is stored as raw bytes, since unlocking needs
 * it before any key exists.
 *
 * @param userId The user.
 * @returns Storage key.
 */
export function secretKeyRecord(userId: string): string {
  return `${userPrefix(userId)}secret-key`;
}

/**
 * Drops everything a device keeps for a user.
 *
 * @param storage Where records live.
 * @param userId The user.
 */
export function clearUser(storage: CloakStorage, userId: string): Promise<void> {
  return storage.lock(userPrefix(userId), () => storage.deletePrefix(userPrefix(userId)));
}

/**
 * Opens a user's records at an unlock (`PROTOCOL.md` §15). Call it only once the bundle and the
 * user's own key statement verified. Records of an older key version may be a thief's: they are
 * deleted with the remembered secret key, and the device starts anew.
 *
 * @param options Whose records.
 * @returns The records.
 * @throws {LocalStateAheadError} when they belong to a newer key version: the server gave an old
 *   bundle. Nothing is deleted.
 */
export async function openLocalState(options: LocalStateOptions): Promise<LocalState> {
  const { storage, userId, keyVersion } = options;
  const all = userPrefix(userId);
  await storage.lock(all, async () => {
    const kept = await keptVersion(storage, userId);
    if (kept === keyVersion) return;
    if (kept !== undefined && kept > keyVersion) throw new LocalStateAheadError(kept);
    await storage.deletePrefix(all);
    await storage.set(ownerRecord(userId), encodeJson({ keyVersion }));
  });
  return createLocalState(options);
}

/** Records under one key. */
interface SealedRecords {
  readonly storage: CloakStorage;
  /** The key derived from the version's `localStateKey`. */
  readonly key: Uint8Array;
  /** Where they are stored. */
  readonly prefix: string;
}

/** Reads and writes records under one key; the caller holds the lock. */
function recordsAt(
  { storage, key, prefix }: SealedRecords,
  requireOpen: () => void = () => undefined,
): Records {
  return {
    async get(record) {
      const name = prefix + record.name;
      const sealed = await storage.get(name);
      requireOpen();
      if (sealed === undefined) return undefined;
      const value = z.safeDecode(record.shape, decodeJson(openLocalRecord(key, name, sealed)));
      if (!value.success)
        throw new CloakCryptoError('invalid_format', 'A local record has an unknown shape');
      return value.data;
    },
    async set(record, value) {
      requireOpen();
      const name = prefix + record.name;
      const plaintext = encodeJson(z.encode(record.shape, value));
      await storage.set(name, sealLocalRecord(key, name, plaintext));
    },
    delete: (record) => storage.delete(prefix + record.name),
    deleteAll: (names) => storage.deletePrefix(prefix + names),
  };
}

/** The records of a user at one key version. */
function createLocalState({
  storage,
  userId,
  keyVersion,
  localStateKey,
}: LocalStateOptions): LocalState {
  const key = deriveLocalRecordKey(localStateKey, userId);
  const all = userPrefix(userId);
  const prefix = `${all}keys-${String(keyVersion)}/`;
  let closed = false;

  const requireOpen = (): void => {
    if (closed) throw new CloakSessionClosedError();
  };
  const records = recordsAt({ storage, key, prefix }, requireOpen);

  /** Runs [work] under the user's lock, once the records are known to be this session's. */
  const locked = <T>(work: () => Promise<T>): Promise<T> =>
    storage.lock(all, async () => {
      requireOpen();
      const kept = await keptVersion(storage, userId);
      if (kept !== keyVersion) throw new LocalStateGoneError(kept !== undefined);
      return work();
    });

  return {
    read: (record) => records.get(record),
    change: (work) => locked(() => work(records)),
    rememberSecretKey: (secretKey) =>
      locked(() =>
        secretKey === undefined
          ? storage.delete(secretKeyRecord(userId))
          : storage.set(secretKeyRecord(userId), secretKey),
      ),
    async names(start) {
      requireOpen();
      const stored = await storage.keys(prefix + start);
      return stored.map((name) => name.slice(prefix.length));
    },
    clear: () => clearUser(storage, userId),
    close() {
      closed = true;
      key.fill(0);
    },
  };
}

/** Name of the record that says which key version a user's records belong to. */
function ownerRecord(userId: string): string {
  return `${userPrefix(userId)}key-version`;
}

/** The key version of a user's records; what does not parse counts as none. */
async function keptVersion(storage: CloakStorage, userId: string): Promise<number | undefined> {
  const stored = await storage.get(ownerRecord(userId));
  if (stored === undefined) return undefined;
  try {
    return ownerShape.safeParse(decodeJson(stored)).data?.keyVersion;
  } catch (error: unknown) {
    if (error instanceof SyntaxError) return undefined;
    throw error;
  }
}

/** JSON as bytes. */
function encodeJson(value: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(value));
}

/** Bytes as JSON. */
function decodeJson(bytes: Uint8Array): unknown {
  return JSON.parse(new TextDecoder().decode(bytes));
}
