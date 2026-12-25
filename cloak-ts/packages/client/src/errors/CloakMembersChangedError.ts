import type { VaultMember } from '../vaults/VerifiedVault.ts';
import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * The members of a vault, or their roles, are not those the user was shown. Nothing was signed; show
 * the new list and ask again.
 */
export class CloakMembersChangedError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** The vault. */
  readonly vaultId: string;
  /** Its members now, by its verified log. */
  readonly members: readonly VaultMember[];

  /**
   * @param vaultId The vault.
   * @param members Its members now.
   */
  constructor(vaultId: string, members: readonly VaultMember[]) {
    super('The members of the vault changed after they were shown');
    this.name = 'CloakMembersChangedError';
    this.vaultId = vaultId;
    this.members = members;
  }
}
