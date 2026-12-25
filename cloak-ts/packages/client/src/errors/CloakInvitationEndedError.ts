import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * The person replaced their keys before they accepted the vault, which ended their invitation
 * (`PROTOCOL.md` §12.4). Nothing changed; offer to invite them again with `addMember`, or to remove them.
 */
export class CloakInvitationEndedError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** The vault. */
  readonly vaultId: string;
  /** Host user id of the person. */
  readonly userId: string;

  /**
   * @param vaultId The vault.
   * @param userId Host user id of the person.
   */
  constructor(vaultId: string, userId: string) {
    super('The invitation ended');
    this.name = 'CloakInvitationEndedError';
    this.vaultId = vaultId;
    this.userId = userId;
  }
}
