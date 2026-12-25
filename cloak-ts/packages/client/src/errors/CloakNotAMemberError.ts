import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * An action on people who are not, or never were, in the vault. Nothing changed for anyone: the id
 * is likely wrong, and the person the user meant still has access (`PROTOCOL.md` §12.0).
 */
export class CloakNotAMemberError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'app';
  /** Host user ids of the people. */
  readonly userIds: readonly string[];

  /** @param userIds Host user ids of the people. */
  constructor(userIds: readonly string[]) {
    super('These people are not members of the vault');
    this.name = 'CloakNotAMemberError';
    this.userIds = userIds;
  }
}
