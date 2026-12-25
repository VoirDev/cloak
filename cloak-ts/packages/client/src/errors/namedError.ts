import type { Keyring } from '../trust/Keyring.ts';
import { CloakApiError } from './CloakApiError.ts';

/**
 * An error as the application gets it: with people named by host user id.
 *
 * @param error Caught value.
 * @param keyring Names people.
 * @returns The error.
 */
export function namedError(error: unknown, keyring: Keyring): unknown {
  return error instanceof CloakApiError ? error.named(keyring.hostIdOf) : error;
}
