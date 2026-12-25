import { equalBytes, headerWriteHash, logHead } from '@voirdev/cloak-crypto';
import type * as z from 'zod';

import { settled } from '../api/outcome.ts';
import { changedVault } from '../api/shapes.ts';
import { answer } from '../api/transport.ts';
import { isCloakApiError } from '../errors/CloakApiError.ts';
import { CloakVaultLogError } from '../errors/CloakVaultLogError.ts';
import { raiseMarks } from '../sections/sectionMarks.ts';
import { askForSections, holdsWrite } from '../sections/storedSections.ts';
import { placeKey } from '../sections/sectionMarks.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { Keyring } from '../trust/Keyring.ts';
import type { ChangeRequest } from './ChangeRequest.ts';
import type { OpenVault } from './OpenVault.ts';
import type { VaultReading } from './VaultBook.ts';

/** How often a change is signed anew because the vault moved. */
const ATTEMPTS = 3;

/** Refusals that somebody else's change explains (`docs/client.md`). */
const MOVED = [
  'vault_changed',
  'identity_version_conflict',
  'already_exists',
  'node_ended',
  'not_found',
] as const;

/** A request with the vault it was built from. */
export interface BuiltRequest {
  /** The request. */
  readonly request: ChangeRequest;
  /** The vault before it; absent for a new vault. */
  readonly vault?: OpenVault | undefined;
}

/**
 * Sends one request. When the outcome is open it looks whether the change is there, and sends the
 * same bytes once more when it is not (`PROTOCOL.md` §12.0).
 *
 * @param context The session.
 * @param built The request.
 * @returns The vault after it.
 * @throws {CloakApiError} why the server refused it, or that nobody knows.
 * @throws {CloakVaultLogError} `state_mismatch` when the server names another log than was signed.
 */
export async function applyChanges(
  context: SessionContext,
  built: BuiltRequest,
): Promise<VaultReading> {
  const { vaultId, changes } = built.request;
  const { lastChangeSeq } = await settled({
    send: async () => {
      const changed = await answer(
        context.api.POST('/vaults/{vaultId}/changes', {
          params: { path: { vaultId } },
          body: { changes: [...changes] },
        }),
        changedVault,
      );
      requireSignedHead(built, changed);
      return changed;
    },
    look: async () => ((await isApplied(context, built)) ? { lastChangeSeq: 0 } : undefined),
  });
  return remember(context, built, lastChangeSeq);
}

/**
 * Refuses an answer that names another vault or log than the one this request was signed for. Others
 * may have added entries only where the request itself adds none.
 */
function requireSignedHead(
  { request }: BuiltRequest,
  { vaultId, logSeq, logHeadHash }: z.output<typeof changedVault>,
): void {
  const { seq, hash } = logHead(request.state);
  const agrees =
    logSeq === seq ? equalBytes(logHeadHash, hash) : logSeq > seq && request.entries.length === 0;
  if (vaultId !== request.vaultId || !agrees)
    throw new CloakVaultLogError(request.vaultId, 'state_mismatch');
}

/** Whether the server shows what a request was to make. It applies whole, so any part tells. */
async function isApplied(context: SessionContext, { request }: BuiltRequest): Promise<boolean> {
  const { vaultId, entries, acceptance, writes, deletions } = request;
  if (entries.length > 0 || acceptance !== undefined) {
    const reading = (await context.book.readAll([vaultId])).get(vaultId);
    if (reading === undefined || reading.status === 'failed') {
      // A new vault the server does not show is one that was not made.
      if (isCloakApiError(reading?.error, 'not_found')) return false;
      throw reading?.error;
    }
    const { points } = reading.status === 'ended' ? reading.state : reading.vault.state;
    if (entries.length > 0)
      return entries.every((hash) => points.some((point) => equalBytes(point.hash, hash)));
    return reading.status === 'open' && reading.vault.accepted;
  }
  const stored = await askForSections(context, vaultId, [
    ...writes,
    // The end of a node is told with any of its sections.
    ...deletions.map(({ nodeId }) => ({ nodeId, sectionName: ANY_SECTION })),
  ]);
  return (
    writes.every((write) => holdsWrite(stored.writes.get(placeKey(write)), write)) &&
    deletions.every(({ nodeId, signature }) => {
      const deletion = stored.ended.get(nodeId)?.deletion;
      return deletion !== undefined && equalBytes(deletion.signature, signature);
    })
  );
}

/** A section name to ask about a node as a whole. */
const ANY_SECTION = 'any';

/** Takes in what a request changed, and remembers its writes as seen (`PROTOCOL.md` §15). */
async function remember(
  { book, local }: SessionContext,
  { request, vault }: BuiltRequest,
  changeSeq: number,
): Promise<VaultReading> {
  const { entries, acceptance, writes, deletions, state } = request;
  const reading: VaultReading =
    entries.length === 0 && acceptance === undefined && vault !== undefined
      ? { status: 'open', vault }
      : await book.applied(request, vault?.view);
  if (reading.status === 'open' && reading.vault.accepted && writes.length + deletions.length > 0)
    await local.change((records) =>
      raiseMarks(records, state, {
        writes: writes.map((write) => ({
          ...write,
          writeHash: headerWriteHash(write),
          changeSeq,
        })),
        ended: new Set(deletions.map(({ nodeId }) => nodeId)),
      }),
    );
  return reading;
}

/** What {@link retrying} makes a change from. */
export interface Basis<T> {
  /** Reads everything the change is built from, as it is now. */
  readonly read: () => Promise<T>;
  /** Where verified data stands, as a text that changes with it. */
  readonly at: (basis: T) => string;
}

/**
 * Makes a change on freshly verified data, and again when somebody else moved it first. It signs
 * anew only once verified data shows that something moved, so a server that claims conflicts cannot
 * collect several signed versions of one change (`docs/client.md`).
 *
 * @param basis What the change is built from.
 * @param change Builds and sends the change.
 * @returns What the change returns.
 */
export async function retrying<T, Result>(
  { read, at }: Basis<T>,
  change: (basis: T) => Promise<Result>,
): Promise<Result> {
  let now = await read();
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await change(now);
    } catch (error: unknown) {
      if (attempt === ATTEMPTS || !isMoved(error)) throw error;
      const before = at(now);
      now = await read();
      if (at(now) === before) throw error;
    }
  }
}

/**
 * Whether somebody else's change explains a refusal.
 *
 * @param error Caught value.
 * @returns Whether to look and perhaps try again.
 */
export function isMoved(error: unknown): boolean {
  return MOVED.some((code) => isCloakApiError(error, code));
}

/**
 * Where a vault stands by verified data: its head, and its members' newest keys.
 *
 * @param keyring People's keys.
 * @param vault The vault.
 * @returns It as a text.
 */
export function positionOf(keyring: Keyring, { id, state, accepted }: OpenVault): string {
  const members = [...state.members.keys()].map((userId) => {
    const version = String(keyring.newest(userId)?.keyVersion);
    return keyring.isDeleted(userId) ? `${version}x` : version;
  });
  return `${id}/${String(logHead(state).seq)}/${String(accepted)}/${members.join('.')}`;
}
