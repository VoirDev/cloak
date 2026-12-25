import { isCloakApiError, type CloakApiErrorCode } from '../errors/CloakApiError.ts';
import { appliesNothing } from './transport.ts';

/**
 * Whether a failed request may have been applied all the same (`PROTOCOL.md` §12.0): no response
 * came, or none that settles it.
 *
 * @param error What the request failed with.
 * @returns Whether the outcome is open.
 */
export function isOutcomeOpen(error: unknown): boolean {
  if (!isCloakApiError(error) || appliesNothing(error.code)) return false;
  return (
    error.code === 'network_error' || error.code === 'unexpected_response' || error.status >= 500
  );
}

/** How {@link settled} makes a change and tells whether it is there. */
export interface ChangeAttempt<T> {
  /** Sends the change, the very same bytes each time. */
  readonly send: () => Promise<T>;
  /** Reads the state the change was to make; `undefined` when it is not there. */
  readonly look: () => Promise<T | undefined>;
  /** Refusals that an earlier attempt which was applied would cause, so they need a look too. */
  readonly refusedWhenDone?: readonly CloakApiErrorCode[] | undefined;
}

/**
 * Makes a change whose response may be lost (`PROTOCOL.md` §12.0): when the outcome is open it looks
 * at the state, and sends the same bytes once more when the change is not there. A refusal of the
 * repeated request is no outcome either, so it looks again.
 *
 * @param attempt How to send and look.
 * @returns What sending or looking gave.
 * @throws What the last request failed with, when the change is not there.
 */
export async function settled<T>(attempt: ChangeAttempt<T>): Promise<T> {
  const { send, look, refusedWhenDone = [] } = attempt;
  try {
    return await send();
  } catch (error: unknown) {
    const open = isOutcomeOpen(error);
    if (!open && !refusedWhenDone.some((code) => isCloakApiError(error, code))) throw error;
    const found = await look();
    if (found !== undefined) return found;
    if (!open) throw error;
  }
  try {
    return await send();
  } catch (error: unknown) {
    const found = await look();
    if (found !== undefined) return found;
    throw error;
  }
}
