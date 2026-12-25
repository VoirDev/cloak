import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * The application passed something the call does not take, such as an id that is no UUID or a record
 * without a section: a mistake in its code. The call changed nothing.
 */
export class CloakInputError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'app';

  /** @param message What is wrong, for developers. */
  constructor(message: string) {
    super(message);
    this.name = 'CloakInputError';
  }
}
