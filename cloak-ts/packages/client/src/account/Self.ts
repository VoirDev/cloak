import type { IdentitySecrets, PublicKeys } from '@voirdev/cloak-crypto';

/** The signed-in user and their keys. */
export interface Self {
  /** Cloak user id. */
  readonly userId: string;
  /** Host user id, which derives it (`PROTOCOL.md` §5.0). */
  readonly hostUserId: string;
  /** Current identity key version. */
  readonly keyVersion: number;
  /** Public keys of that version. */
  readonly keys: PublicKeys;
  /** Every key version of theirs, from the first to this one. */
  readonly chain: readonly PublicKeys[];
  /** Private keys of that version, with earlier encryption keys. */
  readonly secrets: IdentitySecrets;
}
