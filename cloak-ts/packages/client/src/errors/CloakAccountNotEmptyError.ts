import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * The user still owns vaults with other members (`PROTOCOL.md` §5.7). Nothing changed: hand each
 * vault over or delete it, then delete the account again.
 */
export class CloakAccountNotEmptyError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** The vaults. */
  readonly vaultIds: readonly string[];

  /** @param vaultIds The vaults. */
  constructor(vaultIds: readonly string[]) {
    super(`The user owns ${String(vaultIds.length)} vault(s) with other members`);
    this.name = 'CloakAccountNotEmptyError';
    this.vaultIds = vaultIds;
  }
}
