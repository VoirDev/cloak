import type { PublicKeys } from '@voirdev/cloak-crypto';

import { requireRecoveryKey } from './ownIdentity.ts';

/**
 * New credentials made on this device but not sent yet: show the codes, have the user keep them,
 * then send them with {@link PreparedCredentials.complete}. The codes come before the request
 * because one whose response is lost may still have been applied: codes shown only afterwards would
 * then be gone, and the account with them.
 *
 * @typeParam Result What {@link PreparedCredentials.complete} returns.
 */
export interface PreparedCredentials<Result> {
  /** Secret key code (`CS1-…`), for signing in on a new device. */
  readonly secretKeyCode: string;
  /**
   * Recovery code (`CR1-…`), for a lost password or secret key, for stolen keys, for handing a
   * vault over and for deleting the account.
   */
  readonly recoveryKeyCode: string;
  /**
   * Sends the prepared credentials and opens a session with them. Call it once the user has kept
   * the codes, and again after any failure: it then looks at the identity the server holds and
   * finishes when that is exactly what was prepared. Once it succeeded, it returns the same result
   * again.
   *
   * @param typed.recoveryKeyCode The new recovery code, as the user typed it back from where they
   *   keep it: no other can ever be issued (`PROTOCOL.md` §5.5). Never pass the one shown.
   * @returns The result, with a session of the new credentials.
   * @throws {CloakCryptoError} `bad_code` for a mistyped code. Nothing is sent.
   * @throws {CloakUnlockError} `wrong_recovery_key` for another code. Nothing is sent.
   * @throws {CloakApiError} the request's own error otherwise. The new codes are worthless only
   *   after a conflict (`already_exists`, `identity_version_conflict`); after anything else keep the
   *   old codes and the new ones.
   */
  complete(typed: { readonly recoveryKeyCode: string }): Promise<Result>;
}

/** A recovery made on this device but not sent yet: the recovery code stays. */
export interface PreparedRecovery<Result> {
  /** The new secret key code (`CS1-…`). */
  readonly secretKeyCode: string;
  /**
   * As {@link PreparedCredentials.complete}, without a code to type. The new secret key code is
   * worthless only after `credentials_version_conflict`.
   */
  complete(): Promise<Result>;
}

/**
 * Makes a `complete` that runs its steps until each has succeeded once.
 *
 * @param send Stores the credentials; it may be asked again after a failure.
 * @param finish Opens the session once they are stored.
 * @returns The function. Calls made at once share one run.
 */
export function completing<Result>(
  send: () => Promise<void>,
  finish: () => Promise<Result>,
): () => Promise<Result> {
  let running: Promise<Result> | undefined;
  let sent = false;
  const run = async (): Promise<Result> => {
    if (!sent) await send();
    sent = true;
    return finish();
  };
  return () => {
    running ??= run().catch((error: unknown) => {
      running = undefined;
      throw error;
    });
    return running;
  };
}

/**
 * Makes a `complete` that starts only once the user typed back the new recovery code.
 *
 * @param keys The prepared keys.
 * @param complete What to run then.
 * @returns The function.
 */
export function onceTyped<Result>(
  keys: PublicKeys,
  complete: () => Promise<Result>,
): PreparedCredentials<Result>['complete'] {
  return async ({ recoveryKeyCode }) => {
    requireRecoveryKey(recoveryKeyCode, keys);
    return complete();
  };
}
