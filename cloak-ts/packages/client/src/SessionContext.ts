import type { Self } from './account/Self.ts';
import type { ServerInfo } from './api/ServerInfo.ts';
import type { CloakApi } from './api/transport.ts';
import type { LocalState } from './storage/LocalState.ts';
import type { RecordStore } from './storage/sessionRecords.ts';
import type { Keyring } from './trust/Keyring.ts';
import type { CheckpointIndex } from './vaults/CheckpointIndex.ts';
import type { VaultBook } from './vaults/VaultBook.ts';
import type { VaultKeys } from './vaults/VaultKeys.ts';

/** What the operations of one session work with. */
export interface SessionContext {
  /** HTTP client, whose requests end with the session. */
  readonly api: CloakApi;
  /** The server's limits and clock. */
  readonly server: ServerInfo;
  /** The user's records on this device. */
  readonly local: LocalState;
  /** What vaults the user has not accepted with their current keys showed, for this session alone. */
  readonly unaccepted: RecordStore;
  /** People and their keys. */
  readonly keyring: Keyring;
  /** The user. */
  readonly self: Self;
  /** Verified vaults. */
  readonly book: VaultBook;
  /** Opened vault keys. */
  readonly keys: VaultKeys;
  /** What checkpoints hold. */
  readonly checkpoints: CheckpointIndex;
}
