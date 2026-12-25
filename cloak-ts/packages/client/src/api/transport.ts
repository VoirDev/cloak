import { isCloakCryptoError } from '@voirdev/cloak-crypto';
import createClient, { type Client } from 'openapi-fetch';
import type * as z from 'zod';

import { CloakApiError } from '../errors/CloakApiError.ts';
import type { components, paths } from '../generated/cloakApi.ts';

/** Wire schemas of the Cloak API, generated from the OpenAPI spec. */
export type Schemas = components['schemas'];

/** Typed HTTP client of the Cloak API. */
export type CloakApi = Client<paths>;

/** How to reach the host's Cloak endpoints. */
export interface CloakHttpOptions {
  /** Base URL of the API, ending in `/cloak/v1`. */
  readonly baseUrl: string;
  /** Fetch implementation; the global `fetch` by default. */
  readonly fetch?: typeof fetch | undefined;
  /**
   * Headers the host's authentication needs, such as a bearer token, read before every request.
   * Cookie sessions need nothing here.
   */
  readonly headers?: (() => HeadersInit) | undefined;
}

/** Waits, or rejects with the signal's reason when it aborts first. */
export type Sleep = (milliseconds: number, signal: AbortSignal) => Promise<void>;

/**
 * How long the client waits for a server that is busy (`503 busy`) or that the host's guard
 * rate-limits (`429 rate_limited`). The server answers both before applying anything.
 */
const RETRY = {
  /** Most tries of one request, the first included. */
  attempts: 30,
  /** Longest single wait; a server asking for more gets its answer passed on instead. */
  maxWaitMs: 30_000,
  /** Longest wait over all tries of one request. */
  totalWaitMs: 60_000,
} as const;

/** Waits on a timer. */
const sleepOnTimer: Sleep = (milliseconds, signal) =>
  new Promise<void>((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason as Error);
      return;
    }
    const abort = (): void => {
      clearTimeout(timer);
      reject(signal.reason as Error);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', abort);
      resolve();
    }, milliseconds);
    signal.addEventListener('abort', abort, { once: true });
  });

/**
 * The `Retry-After` of a response in milliseconds: delay seconds or an HTTP date.
 *
 * @returns The wait, or `undefined` when the header is absent or unreadable.
 */
function retryAfter(response: Response, now: number): number | undefined {
  const value = response.headers.get('Retry-After')?.trim();
  if (value === undefined || value === '') return undefined;
  if (/^\d+$/.test(value)) return Number(value) * 1000;
  const date = Date.parse(value);
  return Number.isNaN(date) ? undefined : Math.max(0, date - now);
}

/** Codes that say the server applied nothing (`PROTOCOL.md` §12.0). */
const NOTHING_APPLIED: ReadonlySet<string> = new Set(['busy', 'rate_limited']);

/**
 * Whether a problem says that the server applied nothing, so the same request may go again.
 *
 * @param code The problem's code.
 * @returns Whether nothing was applied.
 */
export function appliesNothing(code: string): boolean {
  return NOTHING_APPLIED.has(code);
}

/** Whether an answer is a problem of Cloak's that says nothing was applied. */
async function appliedNothing(response: Response): Promise<boolean> {
  if (response.status !== 429 && response.status !== 503) return false;
  try {
    return appliesNothing(new CloakApiError(0, await response.clone().json()).code);
  } catch {
    // Not JSON, or cut off: not an answer of Cloak's, such as a proxy's.
    return false;
  }
}

/**
 * Wraps fetch so that what reaches the client is either a response or a `CloakApiError`:
 *
 * - a request that never got a response fails with `network_error`, its cause kept. Whether a
 *   change was applied is then unknown, so it is never retried here;
 * - `busy` and `rate_limited` with a `Retry-After` are sent again after that wait, as the very same
 *   bytes: the server applied nothing, and nothing is signed again, so a server that answers
 *   "busy" cannot collect several signed versions of one change. Past {@link RETRY}'s bounds the
 *   answer is passed on. The same status from a proxy is passed on at once.
 *
 * An aborted request rejects with its signal's reason, the `AbortError` a caller expects.
 */
function resilient(base: typeof fetch, sleep: Sleep, ended?: AbortSignal): typeof fetch {
  return async (input, init) => {
    const asked = new Request(input, init);
    const signal = ended === undefined ? asked.signal : AbortSignal.any([asked.signal, ended]);
    const original = new Request(asked, { signal });
    let waited = 0;
    for (let attempt = 1; ; attempt += 1) {
      let response: Response;
      try {
        signal.throwIfAborted();
        response = await base(original.clone());
      } catch (error: unknown) {
        if (signal.aborted) throw signal.reason;
        throw unreachable(error);
      }
      const wait = retryAfter(response, Date.now());
      if (
        attempt >= RETRY.attempts ||
        wait === undefined ||
        wait > RETRY.maxWaitMs ||
        waited + wait > RETRY.totalWaitMs ||
        !(await appliedNothing(response))
      )
        return response;
      await response.body?.cancel();
      await sleep(wait, signal);
      waited += wait;
    }
  };
}

/** The error of a request that got no whole response. */
function unreachable(cause: unknown): CloakApiError {
  const problem = { code: 'network_error', detail: 'The Cloak API could not be reached' };
  return new CloakApiError(0, problem, { cause });
}

/** What {@link createApi} takes beside the application's options. */
export interface ApiOptions {
  /** Aborts every request of the client, such as when its session closes. */
  readonly ended?: AbortSignal | undefined;
  /** How retries wait; a timer by default, replaced only in tests. */
  readonly sleep?: Sleep | undefined;
}

/**
 * Creates the typed HTTP client.
 *
 * @param options Base URL, fetch and host headers.
 * @param internal What ends the client's requests, and how retries wait.
 * @returns The client.
 */
export function createApi(options: CloakHttpOptions, internal: ApiOptions = {}): CloakApi {
  const base = options.fetch ?? ((request) => globalThis.fetch(request));
  const api = createClient<paths>({
    baseUrl: options.baseUrl,
    fetch: resilient(base, internal.sleep ?? sleepOnTimer, internal.ended),
  });
  const headers = options.headers;
  if (headers !== undefined) {
    api.use({
      onRequest({ request }) {
        new Headers(headers()).forEach((value, name) => {
          request.headers.set(name, value);
        });
        return request;
      },
    });
  }
  return api;
}

/** Result shape of an openapi-fetch call. */
interface CallResult {
  /** Body of a successful response. */
  readonly data?: unknown;
  /** Body of a failed response. */
  readonly error?: unknown;
  /** The response. */
  readonly response: Response;
}

/**
 * Awaits a call and reads its body as the API states it. Generated types describe what an honest
 * server sends; this one may send a string where a number belongs, or an id in another spelling, so
 * nothing reads a body before its shape is checked here.
 *
 * @param call Pending openapi-fetch call.
 * @param shape The body's shape, from `shapes.ts`.
 * @returns The body, with keys, hashes and blobs as bytes.
 * @throws {CloakApiError} for any non-2xx response, and `unexpected_response` for a body of another
 *   shape.
 */
export async function answer<Shape extends z.ZodType>(
  call: Promise<CallResult>,
  shape: Shape,
): Promise<z.output<Shape>> {
  const { data, response } = await completed(call);
  return shaped(shape, data, response.status);
}

/**
 * Awaits a call that answers with no body.
 *
 * @param call Pending openapi-fetch call.
 * @throws {CloakApiError} for any other response.
 */
export async function done(call: Promise<CallResult>): Promise<void> {
  const { response } = await completed(call);
  if (response.status !== 204) throw new CloakApiError(response.status, undefined);
}

/** Awaits a call whose response must be a success. */
async function completed(call: Promise<CallResult>): Promise<CallResult> {
  let result: CallResult;
  try {
    result = await call;
  } catch (error: unknown) {
    // A body cut off or that is no JSON fails while openapi-fetch reads it.
    if (error instanceof SyntaxError || error instanceof TypeError) throw unreachable(error);
    throw error;
  }
  if (!result.response.ok) throw new CloakApiError(result.response.status, result.error);
  return result;
}

/**
 * Reads a value the server sent.
 *
 * @param shape Its shape, from `shapes.ts`.
 * @param value The value.
 * @param status Status of the response it came with.
 * @returns The value, with keys, hashes and blobs as bytes.
 * @throws {CloakApiError} `unexpected_response` when it does not fit.
 */
function shaped<Shape extends z.ZodType>(
  shape: Shape,
  value: unknown,
  status = 200,
): z.output<Shape> {
  try {
    const result = shape.safeParse(value);
    if (result.success) return result.data;
  } catch (error: unknown) {
    // Base64url with stray bits passes the pattern and fails to decode.
    if (!isCloakCryptoError(error)) throw error;
  }
  throw new CloakApiError(status, undefined);
}
