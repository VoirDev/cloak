import { LocalStateGoneError } from '../storage/LocalState.ts';
import { CloakSessionClosedError } from './CloakSessionClosedError.ts';
import { CloakSessionOutdatedError } from './CloakSessionOutdatedError.ts';

/**
 * Whether an error ends the session rather than being about one vault.
 *
 * @param error Caught value.
 * @returns Whether nothing else of the session can go on.
 */
export function endsSession(error: unknown): boolean {
  return (
    error instanceof LocalStateGoneError ||
    error instanceof CloakSessionClosedError ||
    error instanceof CloakSessionOutdatedError
  );
}
