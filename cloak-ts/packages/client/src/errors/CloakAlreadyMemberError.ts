import type { Role } from '@voirdev/cloak-crypto';

import type { CloakErrorKind } from './CloakErrorKind.ts';

/** The person to add is a member with another role. Nothing changed; offer `setRole`. */
export class CloakAlreadyMemberError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** The vault. */
  readonly vaultId: string;
  /** Host user id of the person. */
  readonly userId: string;
  /** The role they have. */
  readonly role: Role;

  /**
   * @param vaultId The vault.
   * @param userId Host user id of the person.
   * @param role The role they have.
   */
  constructor(vaultId: string, userId: string, role: Role) {
    super(`This person is a member already, as ${role}`);
    this.name = 'CloakAlreadyMemberError';
    this.vaultId = vaultId;
    this.userId = userId;
    this.role = role;
  }
}
