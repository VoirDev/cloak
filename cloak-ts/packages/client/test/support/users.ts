import { cloakUserId, derivePasswordKey, toBase64Url } from '@voirdev/cloak-crypto';
import { inject } from 'vitest';

import {
  createCloakClient,
  createMemoryStorage,
  type CloakClient,
  type CloakSession,
  type CloakStorage,
  type PasswordHasher,
} from '../../src/index.ts';

/** The dev host trusts this header as its session. */
export const USER_HEADER = 'X-Cloak-Dev-User';

/** The password every test user has. */
export const PASSWORD = 'correct horse';

/**
 * What stands between a client and the real server. Everything a hostile server or a broken network
 * can do to a client, a test does through these.
 */
export interface Wire {
  /** Answers a request instead of the real server; throwing is a lost connection. */
  intercept?: ((request: Request) => Promise<Response | undefined>) | undefined;
  /** Replaces a real response. */
  rewrite?: ((request: Request, response: Response) => Promise<Response | undefined>) | undefined;
}

/** A device of a user. */
export interface Device {
  readonly client: CloakClient;
  readonly storage: CloakStorage;
  readonly wire: Wire;
}

/** A registered user on their first device. */
export interface User extends Device {
  /** Host user id. */
  readonly userId: string;
  /** Cloak user id, for messages a hostile server forges. */
  readonly cloakId: string;
  readonly session: CloakSession;
  readonly secretKeyCode: string;
  readonly recoveryKeyCode: string;
}

/** Stands in for Argon2id, which takes most of a test's time and which the account tests run. */
const quickHasher: PasswordHasher = async (password, { salt }) =>
  new Uint8Array(
    await crypto.subtle.digest(
      'SHA-256',
      Uint8Array.from(new TextEncoder().encode(password + toBase64Url(salt))),
    ),
  );

/** Runs Argon2id as a client does by default. */
export const argon2id: PasswordHasher = derivePasswordKey;

/** Creates a device of a host user; the server knows them by a header. */
export function deviceOf(
  userId: string,
  storage = createMemoryStorage(),
  passwordHasher: PasswordHasher | undefined = quickHasher,
): Device {
  const wire: Wire = {};
  const client = createCloakClient({
    baseUrl: inject('cloakBaseUrl'),
    storage,
    passwordHasher,
    headers: () => ({ [USER_HEADER]: userId }),
    fetch: async (input, init) => {
      const request = new Request(input, init);
      const answered = await wire.intercept?.(request.clone());
      if (answered !== undefined) return answered;
      const response = await fetch(request.clone());
      return (await wire.rewrite?.(request, response.clone())) ?? response;
    },
  });
  return { client, storage, wire };
}

/** Registers a fresh user. */
export async function newUser(): Promise<User> {
  const userId = crypto.randomUUID();
  const device = deviceOf(userId);
  const credentials = await device.client.prepareRegistration({ userId, password: PASSWORD });
  const { secretKeyCode, recoveryKeyCode } = credentials;
  return {
    userId,
    cloakId: cloakUserId(userId),
    ...device,
    secretKeyCode,
    recoveryKeyCode,
    session: await credentials.complete({ recoveryKeyCode }),
  };
}

/** Unlocks a user on a device that has never seen them. */
export async function newDevice(user: User): Promise<Device & { readonly session: CloakSession }> {
  const device = deviceOf(user.userId);
  const { secretKeyCode } = user;
  const session = await device.client.unlock({ password: PASSWORD, secretKeyCode });
  return { ...device, session };
}

/** Lets a user add another one, as if they had compared fingerprints in person. */
export async function meet(user: User, other: User): Promise<void> {
  await user.session.confirmFingerprint(other.userId, other.session.fingerprint);
}

/** Path of a request below `/cloak/v1`. */
export function pathOf(request: Request): string {
  return new URL(request.url).pathname.replace(/^.*\/cloak\/v1/, '');
}

/** Whether a request changes a vault. */
export function isChange(request: Request): boolean {
  return /^\/vaults\/[^/]+\/changes$/.test(pathOf(request));
}

/** Removes a record as the host would, through the development host's test-only hook. */
export async function purge(
  user: User,
  { vaultId, nodeId }: { readonly vaultId: string; readonly nodeId: string },
): Promise<void> {
  const { origin } = new URL(inject('cloakBaseUrl'));
  const url = `${origin}/dev/vaults/${vaultId}/nodes/${nodeId}/purge?user=${user.userId}`;
  const response = await fetch(url, { method: 'POST' });
  const { result } = (await response.json()) as { result?: string };
  if (result !== 'PURGED') throw new Error(`Purge answered ${String(result)}`);
}

/** A moment every earlier change came before and every later one after, by the server's clock too. */
export async function moment(): Promise<Date> {
  const pause = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 20));
  await pause();
  const now = new Date();
  await pause();
  return now;
}

/** Erases a user as the host would, through the development host's test-only hook. */
export async function erase(hostUserId: string): Promise<void> {
  const { origin } = new URL(inject('cloakBaseUrl'));
  const url = `${origin}/dev/users/${encodeURIComponent(hostUserId)}/erase`;
  const response = await fetch(url, { method: 'POST' });
  if (!response.ok) throw new Error(`Erase answered ${String(response.status)}`);
}

/** A JSON response. */
export function json(value: unknown, status = 200): Response {
  return Response.json(value, { status });
}

/** A problem response, as Cloak answers a refusal; `busy` says when to try again. */
export function problem(code: string, status: number): Response {
  const headers = code === 'busy' ? { 'Retry-After': '0' } : {};
  const body = { type: `urn:cloak:problem:${code}`, title: code, status, code };
  return Response.json(body, { status, headers });
}

/** Asks the real server as a user, past whatever stands between it and their client. */
export async function ask<T>(user: User, path: string, body?: unknown): Promise<T> {
  const response = await fetch(`${inject('cloakBaseUrl')}${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { [USER_HEADER]: user.userId, 'content-type': 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return (await response.json()) as T;
}
