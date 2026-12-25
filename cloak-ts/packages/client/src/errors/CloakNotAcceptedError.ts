import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * The vault waits for the user (`PROTOCOL.md` §12.4): it is an invitation, or needs their answer
 * after a key replacement. Nothing changed; show its members and offer `acceptVault` or `leave`.
 */
export class CloakNotAcceptedError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** The vault. */
  readonly vaultId: string;

  /** @param vaultId The vault. */
  constructor(vaultId: string) {
    super('The user has not accepted this vault');
    this.name = 'CloakNotAcceptedError';
    this.vaultId = vaultId;
  }
}
