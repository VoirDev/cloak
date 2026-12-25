import { wipeIdentitySecrets, type IdentitySecrets, type PublicKeys } from '@voirdev/cloak-crypto';

import type { Self } from './account/Self.ts';
import { createServerInfo } from './api/ServerInfo.ts';
import { createApi, type CloakHttpOptions } from './api/transport.ts';
import type { SessionContext } from './SessionContext.ts';
import type { LocalState } from './storage/LocalState.ts';
import { createSessionRecords } from './storage/sessionRecords.ts';
import { createKeyring } from './trust/Keyring.ts';
import { CheckpointIndex } from './vaults/CheckpointIndex.ts';
import { VaultBook } from './vaults/VaultBook.ts';
import { VaultKeys } from './vaults/VaultKeys.ts';

/** An opened identity on this device. */
export interface OpenedAccount {
  /** How to reach the server. */
  readonly http: CloakHttpOptions;
  /** The user's records. */
  readonly local: LocalState;
  /** The user's verified key versions, the last one the opened bundle's. */
  readonly chain: readonly [PublicKeys, ...PublicKeys[]];
  /** The user's host user id. */
  readonly hostUserId: string;
  /** The private keys. */
  readonly secrets: IdentitySecrets;
}

/**
 * Creates what operations with an opened identity work with. {@link closeContext} ends it.
 *
 * @param account The identity.
 * @param ended Aborts every request once it fires.
 * @returns The context.
 */
export function createContext(account: OpenedAccount, ended?: AbortSignal): SessionContext {
  const { http, local, chain, hostUserId, secrets } = account;
  const keys = chain.at(-1) ?? chain[0];
  const { userId, keyVersion } = keys;
  const self: Self = { userId, hostUserId, keyVersion, keys, chain, secrets };
  const api = createApi(http, { ended });
  const server = createServerInfo(api);
  const keyring = createKeyring(api, local, chain, hostUserId);
  return {
    api,
    server,
    local,
    unaccepted: createSessionRecords(local),
    keyring,
    self,
    book: new VaultBook({ api, keyring, local, self }),
    keys: new VaultKeys(api, self),
    checkpoints: new CheckpointIndex(api, server.limits),
  };
}

/** Overwrites every key a context holds. Nothing may use it any more. */
export function closeContext({ keys, local, self }: SessionContext): void {
  keys.close();
  local.close();
  wipeIdentitySecrets(self.secrets);
}
