import type { CloakErrorKind } from './CloakErrorKind.ts';

/** How the user's access to a vault ended, by its verified log. */
export type CloakAccessEndedReason = 'removed' | 'left' | 'vault_deleted';

/**
 * The user is no longer in the vault, by its verified log (`PROTOCOL.md` §15). The device dropped
 * what it kept about it, except for the head it verified.
 */
export class CloakAccessEndedError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'access_ended';
  /** The vault. */
  readonly vaultId: string;
  /** How it ended. */
  readonly reason: CloakAccessEndedReason;
  /** Host user id of who signed it; absent when this device cannot name them. */
  readonly byUserId: string | undefined;

  /**
   * @param vaultId The vault.
   * @param reason How it ended.
   * @param byUserId Host user id of who signed it.
   */
  constructor(vaultId: string, reason: CloakAccessEndedReason, byUserId: string | undefined) {
    super(`The user is no longer in the vault: ${reason}`);
    this.name = 'CloakAccessEndedError';
    this.vaultId = vaultId;
    this.reason = reason;
    this.byUserId = byUserId;
  }
}
