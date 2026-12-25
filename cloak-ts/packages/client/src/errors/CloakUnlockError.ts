import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * Which secret did not open the keys:
 *
 * - `wrong_credentials`: the password or the secret key; the client cannot tell which;
 * - `wrong_recovery_key`: the recovery key is not this user's current one.
 */
export type CloakUnlockErrorReason = 'wrong_credentials' | 'wrong_recovery_key';

/** What each reason says to a developer. */
const MESSAGES: Readonly<Record<CloakUnlockErrorReason, string>> = {
  wrong_credentials: 'The password or the secret key is wrong',
  wrong_recovery_key: 'The recovery key is wrong',
};

/** A password or a code the user typed is wrong. Nothing was changed. */
export class CloakUnlockError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** Which secret is wrong. */
  readonly reason: CloakUnlockErrorReason;

  /**
   * @param reason Which secret is wrong.
   * @param options Standard error options, keeping the underlying error as `cause`.
   */
  constructor(reason: CloakUnlockErrorReason, options?: ErrorOptions) {
    super(MESSAGES[reason], options);
    this.name = 'CloakUnlockError';
    this.reason = reason;
  }
}
