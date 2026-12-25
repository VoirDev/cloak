import {
  cloakUserId,
  createIdentity,
  fingerprint,
  fromRecoveryKeyCode,
  fromSecretKeyCode,
  randomBytes,
  replaceIdentityKeys,
  toRecoveryKeyCode,
  toSecretKeyCode,
  wipeIdentitySecrets,
  type IdentitySecrets,
  type NewKeyVersion,
  type PasswordHasher,
} from '@voirdev/cloak-crypto';

import { newCredentials, storeCredentials } from './account/credentials.ts';
import { openWithPassword, openWithRecoveryKey } from './account/openBundles.ts';
import { readIdentity, verifyOwnKeys } from './account/ownIdentity.ts';
import {
  completing,
  onceTyped,
  type PreparedCredentials,
  type PreparedRecovery,
} from './account/PreparedCredentials.ts';
import { register } from './account/registration.ts';
import { replaceKeys } from './account/replaceKeys.ts';
import type { Identity } from './api/shapes.ts';
import { createApi, type CloakHttpOptions } from './api/transport.ts';
import { openSession, type CloakSession } from './CloakSession.ts';
import { closeContext, createContext, type OpenedAccount } from './createContext.ts';
import { isCloakApiError } from './errors/CloakApiError.ts';
import { CloakKeyChangedError } from './errors/CloakKeyChangedError.ts';
import { CloakSessionClosedError } from './errors/CloakSessionClosedError.ts';
import { CloakSecretKeyMissingError } from './errors/CloakSecretKeyMissingError.ts';
import { namedError } from './errors/namedError.ts';
import type { SessionContext } from './SessionContext.ts';
import type { CloakStorage } from './storage/CloakStorage.ts';
import {
  clearUser,
  LocalStateAheadError,
  LocalStateGoneError,
  openLocalState,
  secretKeyRecord,
  userPrefix,
  type LocalState,
} from './storage/LocalState.ts';

/** Options of {@link createCloakClient}. */
export interface CloakClientOptions extends CloakHttpOptions {
  /**
   * Where the device keeps what it verified and, when asked, the secret key (`PROTOCOL.md` §15):
   * `createIndexedDbStorage()` in browsers. It has no default, since a device that forgets
   * everything catches neither a rollback nor swapped keys.
   */
  readonly storage: CloakStorage;
  /**
   * Where Argon2id runs when a password is set or checked. By default it runs in the calling
   * thread, which freezes a browser page for a second or more; pass `createWorkerPasswordHasher`
   * to run it in a Web Worker instead.
   */
  readonly passwordHasher?: PasswordHasher | undefined;
}

/** Whether to keep the secret key on this device, so later unlocks need only the password. */
export interface RememberSecretKeyOption {
  /**
   * Keep the secret key in {@link CloakClientOptions.storage}. It is stored as is: anyone who can
   * read the store then needs only the password. Off by default.
   */
  readonly rememberSecretKey?: boolean | undefined;
}

/** Options of {@link CloakClient.prepareKeyReplacement}. */
export interface KeyReplacementOptions extends RememberSecretKeyOption {
  /** The current recovery code; it signs the new keys. */
  readonly recoveryKeyCode: string;
  /** The new master password. */
  readonly newPassword: string;
}

/**
 * What the server knows of the signed-in user's identity:
 *
 * - `registered`: it exists; {@link CloakClient.unlock} opens it;
 * - `none`: the server knows none; {@link CloakClient.prepareRegistration} may follow, unless this
 *   device remembers the user's secret key: then the server lost or hides the identity;
 * - `deleted`: it was deleted; this host user id can never register again.
 */
export type IdentityStatus = 'registered' | 'none' | 'deleted';

/** Entry point of a Cloak client. */
export interface CloakClient {
  /**
   * Tells whether the signed-in user has an identity, before asking for any password.
   *
   * @param options.signal Aborts the request; the promise then rejects with the `AbortError`.
   */
  identityStatus(options?: { readonly signal?: AbortSignal | undefined }): Promise<IdentityStatus>;

  /**
   * Makes the identity of the signed-in host user (`PROTOCOL.md` §12.1). Nothing is sent yet: show
   * both codes, ask the user to keep them, then call {@link PreparedCredentials.complete} with the
   * recovery code they typed back.
   *
   * @param options.userId The host's id of the signed-in user, which its authentication must give
   *   for the same request.
   * @param options.password The new master password.
   * @returns The codes to show and the step that registers.
   */
  prepareRegistration(
    options: { readonly userId: string; readonly password: string } & RememberSecretKeyOption,
  ): Promise<PreparedCredentials<CloakSession>>;

  /**
   * Unlocks the signed-in user's identity on this device.
   *
   * @throws {CloakSecretKeyMissingError} when no code was given and none is remembered.
   * @throws {CloakUnlockError} `wrong_credentials` for a wrong password or secret key.
   * @throws {CloakCryptoError} `invalid_kdf` when the server serves KDF parameters outside the
   *   protocol's bounds; `bad_code` for a mistyped secret key code.
   * @throws {CloakKeyChangedError} when the server passes other or older keys off as the user's.
   */
  unlock(
    options: {
      readonly password: string;
      readonly secretKeyCode?: string | undefined;
    } & RememberSecretKeyOption,
  ): Promise<CloakSession>;

  /**
   * Changes the master password; the keys and both codes stay. It does not help after a leak:
   * a server that kept the old bundle still opens it with the old password and secret key.
   *
   * @throws {CloakUnlockError} `wrong_credentials` for a wrong password or secret key.
   */
  changePassword(options: {
    readonly password: string;
    readonly newPassword: string;
    readonly secretKeyCode?: string | undefined;
  }): Promise<void>;

  /**
   * Recovers a lost password or secret key with the recovery key (`PROTOCOL.md` §5.5). Nothing is
   * sent yet: show the new secret key code, then call `complete()`. The recovery code stays.
   *
   * @throws {CloakUnlockError} `wrong_recovery_key` for a recovery key that is not the user's.
   */
  prepareRecovery(
    options: {
      readonly recoveryKeyCode: string;
      readonly newPassword: string;
    } & RememberSecretKeyOption,
  ): Promise<PreparedRecovery<CloakSession>>;

  /**
   * Replaces the user's keys, such as after a theft (`PROTOCOL.md` §5.6). Nothing is sent yet: show
   * both new codes, then call `complete()` with the new recovery code the user typed back. It ends
   * the old keys at once; the session it gives goes on vault by vault. `docs/client.md` lists what
   * to tell the user.
   *
   * @returns The codes, and the step that replaces the keys.
   * @throws {CloakUnlockError} `wrong_recovery_key` for a recovery key that is not the user's.
   */
  prepareKeyReplacement(options: KeyReplacementOptions): Promise<PreparedCredentials<CloakSession>>;

  /**
   * Shows the secret key code again on a device that remembers it, once the password opens the
   * identity.
   *
   * @throws {CloakSecretKeyMissingError} when this device does not remember it.
   * @throws {CloakUnlockError} `wrong_credentials` for a wrong password.
   */
  showSecretKeyCode(options: { readonly password: string }): Promise<string>;

  /** Tells whether this device remembers a user's secret key, by host user id. */
  remembersSecretKey(hostUserId: string): Promise<boolean>;

  /** Forgets a user's remembered secret key, by host user id. */
  forgetSecretKey(hostUserId: string): Promise<void>;

  /**
   * Drops everything this device keeps for a user, by host user id (`PROTOCOL.md` §15), to sign
   * them out of the device for good. Afterwards the device trusts the server as a new one would.
   */
  forgetUser(hostUserId: string): Promise<void>;
}

/** An identity opened on this device. */
interface OpenedIdentity {
  /** The identity as the server states it. */
  readonly identity: Identity;
  /** Its private keys. */
  readonly secrets: IdentitySecrets;
  /** The secret key that opened it; the caller overwrites it. */
  readonly secretKey: Uint8Array;
}

/**
 * Creates a Cloak client for one host application.
 *
 * @param options How to reach `/cloak/v1` and where to keep local state.
 * @returns The client.
 */
export function createCloakClient(options: CloakClientOptions): CloakClient {
  const api = createApi(options);
  const { storage, passwordHasher } = options;

  /** Opens the identity with the password and the typed or remembered secret key. */
  async function open(password: string, secretKeyCode?: string): Promise<OpenedIdentity> {
    // A mistyped code needs no request.
    const typed = secretKeyCode === undefined ? undefined : fromSecretKeyCode(secretKeyCode);
    let secretKey = typed;
    try {
      const identity = await readIdentity(api);
      secretKey ??= await storage.get(secretKeyRecord(identity.keys.userId));
      if (secretKey === undefined) throw new CloakSecretKeyMissingError(identity.hostUserId);
      const secrets = await openWithPassword(identity, { password, secretKey, passwordHasher });
      return { identity, secrets, secretKey };
    } catch (error: unknown) {
      secretKey?.fill(0);
      throw error;
    }
  }

  /** Opens the identity with a typed recovery code; the recovery key goes to [use] only. */
  async function openRecovered<T>(
    recoveryKeyCode: string,
    use: (identity: Identity, secrets: IdentitySecrets, recoveryKey: Uint8Array) => Promise<T>,
  ): Promise<T> {
    const recoveryKey = fromRecoveryKeyCode(recoveryKeyCode);
    try {
      const identity = await readIdentity(api);
      return await use(identity, openWithRecoveryKey(identity, recoveryKey), recoveryKey);
    } finally {
      recoveryKey.fill(0);
    }
  }

  /**
   * Opens a session with the keys of an opened bundle. The user's own key statements verify before
   * the device's records are touched (`PROTOCOL.md` §12.2).
   */
  async function sessionOf(
    identity: Identity,
    secrets: IdentitySecrets,
    secretKey: (local: LocalState) => Promise<void>,
  ): Promise<CloakSession> {
    try {
      const account = await accountOf(identity, secrets);
      await secretKey(account.local);
      return openSession(account);
    } catch (error: unknown) {
      if (!(error instanceof LocalStateGoneError)) throw error;
      throw new CloakSessionClosedError(error.keysReplaced ? 'keys_replaced' : 'user_forgotten');
    }
  }

  /** Opens a session with keys this device just made and stored. */
  async function sessionOfNew(created: NewKeyVersion, remember = false): Promise<CloakSession> {
    const { keys, secrets, secretKey } = created;
    // The statements must lead to the keys made here, whatever the server says of the identity.
    const identity: Identity = { ...(await readIdentity(api)), keys: { ...keys, cryptoSuite: 1 } };
    const session = await sessionOf(identity, secrets, (local) =>
      local.rememberSecretKey(remember ? secretKey : undefined),
    );
    secretKey.fill(0);
    return session;
  }

  /** Verifies the user's own key statements, then opens the device's records. */
  async function accountOf(identity: Identity, secrets: IdentitySecrets): Promise<OpenedAccount> {
    const { keys, hostUserId } = identity;
    const chain = await verifyOwnKeys(api, identity);
    let local: LocalState;
    try {
      local = await openLocalState({
        storage,
        userId: keys.userId,
        keyVersion: keys.keyVersion,
        localStateKey: secrets.localStateKey,
      });
    } catch (error: unknown) {
      if (!(error instanceof LocalStateAheadError)) throw error;
      throw new CloakKeyChangedError(hostUserId, { served: fingerprint(keys), confirmed: false });
    }
    return { http: options, local, chain, hostUserId, secrets };
  }

  /** The codes of new keys, whose recovery key is overwritten: nothing needs it any more. */
  function codesOf(created: NewKeyVersion): { secretKeyCode: string; recoveryKeyCode: string } {
    const codes = {
      secretKeyCode: toSecretKeyCode(created.secretKey),
      recoveryKeyCode: toRecoveryKeyCode(created.recoveryKey),
    };
    created.recoveryKey.fill(0);
    return codes;
  }

  return {
    async identityStatus({ signal } = {}) {
      try {
        await readIdentity(api, signal);
        return 'registered';
      } catch (error: unknown) {
        // By code, not status: a 404 that is no Cloak problem, such as a wrong base URL, must not
        // read as "never registered".
        if (isCloakApiError(error, 'identity_required')) return 'none';
        if (isCloakApiError(error, 'identity_deleted')) return 'deleted';
        throw error;
      }
    },

    async prepareRegistration({ userId: hostUserId, password, rememberSecretKey }) {
      const created = await createIdentity(cloakUserId(hostUserId), password, passwordHasher);
      const complete = completing(
        () => register(api, created),
        () => sessionOfNew(created, rememberSecretKey),
      );
      return { ...codesOf(created), complete: onceTyped(created.keys, complete) };
    },

    async unlock({ password, secretKeyCode, rememberSecretKey }) {
      const { identity, secrets, secretKey } = await open(password, secretKeyCode);
      try {
        return await sessionOf(identity, secrets, async (local) => {
          if (rememberSecretKey === true) await local.rememberSecretKey(secretKey);
        });
      } catch (error: unknown) {
        wipeIdentitySecrets(secrets);
        throw error;
      } finally {
        secretKey.fill(0);
      }
    },

    async changePassword({ password, newPassword, secretKeyCode }) {
      const { identity, secrets, secretKey } = await open(password, secretKeyCode);
      try {
        await verifyOwnKeys(api, identity);
        const unlock = { password: newPassword, secretKey, passwordHasher };
        await storeCredentials(api, await newCredentials(identity, secrets, unlock));
      } finally {
        secretKey.fill(0);
        wipeIdentitySecrets(secrets);
      }
    },

    prepareRecovery({ recoveryKeyCode, newPassword, rememberSecretKey }) {
      return openRecovered(recoveryKeyCode, async (identity, secrets) => {
        const secretKey = randomBytes(16);
        const unlock = { password: newPassword, secretKey, passwordHasher };
        const prepare = async () => {
          await verifyOwnKeys(api, identity);
          return newCredentials(identity, secrets, unlock);
        };
        const credentials = await prepare().catch((error: unknown) => {
          secretKey.fill(0);
          wipeIdentitySecrets(secrets);
          throw error;
        });
        const complete = completing(
          () => storeCredentials(api, credentials),
          async () => {
            const remembered = rememberSecretKey === true ? secretKey : undefined;
            const session = await sessionOf(identity, secrets, (local) =>
              local.rememberSecretKey(remembered),
            );
            secretKey.fill(0);
            return session;
          },
        );
        return { secretKeyCode: toSecretKeyCode(secretKey), complete };
      });
    },

    async prepareKeyReplacement({ recoveryKeyCode, newPassword, rememberSecretKey }) {
      return openRecovered(recoveryKeyCode, async (identity, secrets, recoveryKey) => {
        let context: SessionContext | undefined;
        try {
          const replacing = createContext(await accountOf(identity, secrets));
          context = replacing;
          const created = await replaceIdentityKeys({
            current: identity.keys,
            currentSecrets: secrets,
            currentRecoveryKey: recoveryKey,
            password: newPassword,
            passwordHasher,
          });
          const complete = completing(
            async () => {
              try {
                await replaceKeys(replacing, created);
              } catch (error: unknown) {
                throw namedError(error, replacing.keyring);
              }
              closeContext(replacing);
            },
            () => sessionOfNew(created, rememberSecretKey),
          );
          return { ...codesOf(created), complete: onceTyped(created.keys, complete) };
        } catch (error: unknown) {
          if (context === undefined) {
            wipeIdentitySecrets(secrets);
            throw error;
          }
          closeContext(context);
          throw namedError(error, context.keyring);
        }
      });
    },

    async showSecretKeyCode({ password }) {
      const { secrets, secretKey } = await open(password);
      wipeIdentitySecrets(secrets);
      const code = toSecretKeyCode(secretKey);
      secretKey.fill(0);
      return code;
    },

    async remembersSecretKey(hostUserId) {
      const secretKey = await storage.get(secretKeyRecord(cloakUserId(hostUserId)));
      secretKey?.fill(0);
      return secretKey !== undefined;
    },

    async forgetSecretKey(hostUserId) {
      const userId = cloakUserId(hostUserId);
      await storage.lock(userPrefix(userId), () => storage.delete(secretKeyRecord(userId)));
    },

    async forgetUser(hostUserId) {
      await clearUser(storage, cloakUserId(hostUserId));
    },
  };
}
