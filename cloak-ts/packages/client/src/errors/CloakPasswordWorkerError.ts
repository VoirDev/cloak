import type { CloakErrorKind } from './CloakErrorKind.ts';

/** The password worker did not start, crashed or answered oddly. Nothing changed. */
export class CloakPasswordWorkerError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'app';

  /**
   * @param message What went wrong, for developers.
   * @param options Standard error options, keeping the worker's error as `cause`.
   */
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'CloakPasswordWorkerError';
  }
}
