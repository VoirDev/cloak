import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * Nothing vouches for a person's keys yet, or not enough for handing a vault over (`PROTOCOL.md`
 * §9). Let the user compare fingerprints with them in person, confirm it, and try again. It carries
 * no fingerprint: what the server serves proves nothing until a person compared it.
 */
export class CloakFingerprintRequiredError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** Host user id of the person. */
  readonly userId: string;

  /** @param userId Host user id of the person. */
  constructor(userId: string) {
    super("Confirm this person's fingerprint with them first");
    this.name = 'CloakFingerprintRequiredError';
    this.userId = userId;
  }
}
