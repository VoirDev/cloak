import {
  createVaultLogReader,
  type LogEntry,
  type ReadVaultLogResult,
  type VaultLogState,
} from '@voirdev/cloak-crypto';

import { logPage, type LogPage, type ServedEntry } from '../api/shapes.ts';
import { answer, type CloakApi } from '../api/transport.ts';
import { CloakVaultLogError } from '../errors/CloakVaultLogError.ts';
import type { Keyring } from '../trust/Keyring.ts';
import type { VerifiedHead } from './vaultRecords.ts';

/** Where reading a vault's log starts. */
export interface LogStart {
  /** The newest head this device verified, when it keeps one. */
  readonly head?: VerifiedHead | undefined;
  /** A verified state to continue; without one the log is read from its first entry. */
  readonly from?: VaultLogState | undefined;
}

/** What reading a log uses. */
interface LogSource {
  /** HTTP client. */
  readonly api: CloakApi;
  /** People's keys. */
  readonly keyring: Keyring;
}

/**
 * Reads a vault's log after a start, up to the head the first page names, verifying page by page so
 * that a forged one stops the read. The server picks the pages, so each must continue right after
 * the last entry and bring some (`docs/client.md`).
 *
 * @param source Where to read from.
 * @param vaultId The vault.
 * @param start Where to start.
 * @param first The first page, when it came with the vault's view.
 * @returns What the log's rules say of it.
 * @throws {CloakVaultLogError} `rollback` for a log that ends before the start, and
 *   `state_mismatch` for pages that do not continue the read.
 */
export async function readServedLog(
  source: LogSource,
  vaultId: string,
  start: LogStart,
  first?: LogPage,
): Promise<ReadVaultLogResult> {
  const { api, keyring } = source;
  const reader = createVaultLogReader({
    vaultId,
    trust: keyring.trust,
    from: start.from,
    verifiedHead: start.head,
  });
  let previousHash = start.from?.points.at(-1)?.hash;
  let page = first ?? (await readPage(api, vaultId, reader.nextSeq - 1));
  const { headSeq } = page;
  if (headSeq < reader.nextSeq - 1) throw new CloakVaultLogError(vaultId, 'rollback');
  for (;;) {
    const { items } = page;
    const isWhole =
      page.headSeq >= headSeq &&
      items.every(({ seq }, index) => seq === reader.nextSeq + index && seq <= page.headSeq);
    if (!isWhole) throw new CloakVaultLogError(vaultId, 'state_mismatch');
    // Entries made since the first page wait for the next read, which gets a view as new as they.
    const entries = items.filter(({ seq }) => seq <= headSeq);
    await loadKeys(keyring, entries);
    const chained = entries.map((entry) => {
      const linked = toLogEntry(vaultId, entry, previousHash);
      previousHash = entry.entryHash;
      return linked;
    });
    const refused = reader.read(chained);
    if (refused !== undefined) return refused;
    if (reader.nextSeq > headSeq) return reader.finish();
    if (entries.length === 0 && page !== first)
      throw new CloakVaultLogError(vaultId, 'state_mismatch');
    page = await readPage(api, vaultId, reader.nextSeq - 1);
  }
}

/**
 * Reads the page of a log after an entry.
 *
 * @param api HTTP client.
 * @param vaultId The vault.
 * @param afterSeq The entry; 0 for the first page.
 * @returns The page, not verified.
 */
export function readPage(api: CloakApi, vaultId: string, afterSeq: number): Promise<LogPage> {
  const query = { limit: 100, ...(afterSeq === 0 ? {} : { afterSeq }) };
  return answer(
    api.GET('/vaults/{vaultId}/log', { params: { path: { vaultId }, query } }),
    logPage,
  );
}

/** Loads the keys of everyone in some entries, again for whoever signs with a version not known. */
async function loadKeys(keyring: Keyring, entries: readonly ServedEntry[]): Promise<void> {
  const versions = entries.flatMap((entry) => {
    const author = [entry.authorUserId, entry.authorKeyVersion] as const;
    const { subjectUserId, subjectKeyVersion } = entry;
    return subjectUserId === undefined
      ? [author]
      : [author, [subjectUserId, subjectKeyVersion ?? 0] as const];
  });
  await keyring.load(versions.map(([userId]) => userId));
  const newer = versions.filter(
    ([userId, keyVersion]) => (keyring.newest(userId)?.keyVersion ?? 0) < keyVersion,
  );
  await keyring.load(
    newer.map(([userId]) => userId),
    true,
  );
}

/**
 * An entry as the log's rules read it, linked to the one before it.
 *
 * @param vaultId The vault.
 * @param served The entry as served.
 * @param previousHash `entryHash` of the one before it.
 * @returns The entry.
 */
export function toLogEntry(
  vaultId: string,
  served: ServedEntry,
  previousHash: Uint8Array | undefined,
): LogEntry {
  const { confirmationSignature, ...fields } = served;
  return { ...fields, vaultId, previousHash, confirmation: confirmationSignature };
}
