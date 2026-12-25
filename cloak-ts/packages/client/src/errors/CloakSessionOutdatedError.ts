import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * The user replaced their keys on another device, as signed key statements show (`PROTOCOL.md`
 * §5.6). The session closed itself; ask for the new password and `CS1-` code.
 */
export class CloakSessionOutdatedError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';

  constructor() {
    super('The user replaced their keys on another device; unlock with the new ones');
    this.name = 'CloakSessionOutdatedError';
  }
}
