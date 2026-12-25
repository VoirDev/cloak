import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * A fingerprint the user confirmed is not one of the person's keys (`PROTOCOL.md` §9). Nothing
 * changed: it was mistyped, or the server serves false keys.
 */
export class CloakFingerprintMismatchError extends Error {
  /** What an application does with it: a warning when it contradicts an earlier comparison. */
  readonly kind: CloakErrorKind;
  /** Host user id of the person. */
  readonly userId: string;
  /**
   * Whether it contradicts keys the user compared in person before: one of the two comparisons was
   * with false keys.
   */
  readonly confirmedBefore: boolean;

  /**
   * @param userId Host user id of the person.
   * @param confirmedBefore Whether it contradicts keys confirmed before.
   */
  constructor(userId: string, confirmedBefore: boolean) {
    super('This fingerprint does not belong to the keys of this person');
    this.name = 'CloakFingerprintMismatchError';
    this.kind = confirmedBefore ? 'attack_possible' : 'user';
    this.userId = userId;
    this.confirmedBefore = confirmedBefore;
  }
}
