import type { CloakSessionClosedError } from './errors/CloakSessionClosedError.ts';

/**
 * Lets a session's operations in until it closes, and tells when the last one ended, so keys are
 * wiped only once nothing uses them: a write sealed under a wiped key would be readable by anyone.
 */
export class SessionGate {
  readonly #ended = new AbortController();
  #running = 0;
  #idle: (() => void) | undefined;

  /** Aborts, with why the session closed, once closing begins. */
  get ended(): AbortSignal {
    return this.#ended.signal;
  }

  /**
   * Runs one operation, unless closing has begun.
   *
   * @param operation The operation.
   * @returns Its result.
   * @throws {CloakSessionClosedError} once closing has begun, also for an operation it cut off.
   */
  async run<T>(operation: () => Promise<T>): Promise<T> {
    this.ended.throwIfAborted();
    this.#running += 1;
    try {
      return await operation();
    } catch (error: unknown) {
      this.ended.throwIfAborted();
      throw error;
    } finally {
      this.#running -= 1;
      if (this.#running === 0) this.#idle?.();
    }
  }

  /**
   * Turns away new operations and aborts the requests of running ones. The first reason stays.
   *
   * @param reason Why the session closes, as every later call is told.
   */
  shut(reason: CloakSessionClosedError): void {
    this.#ended.abort(reason);
  }

  /** Resolves once no operation runs any more. Call it once, after {@link SessionGate.shut}. */
  async idle(): Promise<void> {
    if (this.#running === 0) return;
    await new Promise<void>((resolve) => {
      this.#idle = resolve;
    });
  }
}
