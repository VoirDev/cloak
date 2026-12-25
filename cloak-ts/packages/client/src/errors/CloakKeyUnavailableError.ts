import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * The vault's current key, as someone sent it to the user, does not open or is not the one the log
 * commits (`PROTOCOL.md` §6.3). An admin or the owner has to renew it with a rotation.
 */
export class CloakKeyUnavailableError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** The vault. */
  readonly vaultId: string;
  /** The key version this user cannot open. */
  readonly keyVersion: number;

  /**
   * @param vaultId The vault.
   * @param keyVersion The key version this user cannot open.
   */
  constructor(vaultId: string, keyVersion: number) {
    super('The vault key this user was sent does not open; an admin has to renew it');
    this.name = 'CloakKeyUnavailableError';
    this.vaultId = vaultId;
    this.keyVersion = keyVersion;
  }
}
