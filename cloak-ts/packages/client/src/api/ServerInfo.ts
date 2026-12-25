import { isCloakApiError } from '../errors/CloakApiError.ts';
import { meta, type Limits } from './shapes.ts';
import { answer, type CloakApi } from './transport.ts';

/** How long a statement with a `notAfter` may be sent; the server takes at most 10 minutes. */
const STATEMENT_SECONDS = 300;

/**
 * What the server says of itself (`GET /meta`, `PROTOCOL.md` §13): the limits that bound what one
 * read may hold and one request may carry, and its clock. It is asked once per session.
 */
export interface ServerInfo {
  /** The server's limits. */
  readonly limits: () => Promise<Limits>;

  /**
   * A `notAfter` for a statement signed now, by the server's clock (`PROTOCOL.md` §5.7), so a device
   * whose clock is wrong can still sign one.
   *
   * @param again Whether to read the clock again, once the server refused the time.
   * @returns Unix time in seconds.
   */
  readonly notAfter: (again?: boolean) => Promise<number>;
}

/**
 * Creates the reader.
 *
 * @param api HTTP client.
 * @returns The reader; a failed request is asked again on the next call.
 */
export function createServerInfo(api: CloakApi): ServerInfo {
  let asked: Promise<{ readonly limits: Limits; readonly ahead: number }> | undefined;
  const ask = (again = false) => {
    if (again) asked = undefined;
    asked ??= answer(api.GET('/meta'), meta).then(
      ({ limits, now }) => ({ limits, ahead: Date.parse(now) - Date.now() }),
      (error: unknown) => {
        asked = undefined;
        throw error;
      },
    );
    return asked;
  };
  return {
    limits: async () => (await ask()).limits,
    notAfter: async (again) => {
      const { ahead } = await ask(again);
      return Math.floor((Date.now() + ahead) / 1000) + STATEMENT_SECONDS;
    },
  };
}

/**
 * Sends a statement that is valid for a few minutes, and once more by a clock read anew when the
 * server refuses its time (`PROTOCOL.md` §5.6).
 *
 * @param server The server's clock.
 * @param send Signs with a `notAfter` and sends.
 * @returns What sending gave.
 */
export async function sentInTime<T>(
  server: ServerInfo,
  send: (notAfter: number) => Promise<T>,
): Promise<T> {
  try {
    return await send(await server.notAfter());
  } catch (error: unknown) {
    if (!isTimeRefused(error)) throw error;
    return send(await server.notAfter(true));
  }
}

/** Whether the server refused a statement for a time in it. */
function isTimeRefused(error: unknown): boolean {
  return (
    isCloakApiError(error, 'validation_failed') &&
    error.fieldErrors.some(
      ({ pointer, code }) => pointer === '/notAfter' && (code === 'expired' || code === 'maximum'),
    )
  );
}
