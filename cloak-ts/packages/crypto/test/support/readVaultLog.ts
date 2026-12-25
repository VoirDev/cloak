import {
  createVaultLogReader,
  type LogEntry,
  type ReadVaultLogResult,
  type VaultLogStart,
} from '../../src/vault/readVaultLog.ts';

/** Reads a whole log at once: what a client does page by page. */
export function readVaultLog({
  entries,
  ...start
}: VaultLogStart & { readonly entries: readonly LogEntry[] }): ReadVaultLogResult {
  const reader = createVaultLogReader(start);
  return reader.read(entries) ?? reader.finish();
}
