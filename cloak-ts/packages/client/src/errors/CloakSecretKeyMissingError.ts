import type { CloakErrorKind } from './CloakErrorKind.ts';

/** This device remembers no secret key for the user; ask for their `CS1-` code. */
export class CloakSecretKeyMissingError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** Host user id of the user whose secret key is unknown on this device. */
  readonly userId: string;

  /** @param userId Host user id of the user. */
  constructor(userId: string) {
    super('This device does not know the secret key; ask the user for their secret key code');
    this.name = 'CloakSecretKeyMissingError';
    this.userId = userId;
  }
}
