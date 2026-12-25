import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * Why a session is closed:
 *
 * - `closed`: the application called `close()`, or the session deleted its account;
 * - `keys_replaced`, `account_deleted`, `user_forgotten`: done in another tab or process.
 */
export type CloakSessionClosedReason =
  'closed' | 'keys_replaced' | 'account_deleted' | 'user_forgotten';

/** The session is closed and its keys are wiped; unlock again for a new one. */
export class CloakSessionClosedError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind;
  /** Why it is closed. */
  readonly reason: CloakSessionClosedReason;

  /** @param reason Why it is closed. */
  constructor(reason: CloakSessionClosedReason = 'closed') {
    super(`The session is closed: ${reason}`);
    this.name = 'CloakSessionClosedError';
    this.kind = reason === 'closed' ? 'app' : 'user';
    this.reason = reason;
  }
}
