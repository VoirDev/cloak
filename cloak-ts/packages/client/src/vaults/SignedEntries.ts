import { entryHash, equalBytes, logHead } from '@voirdev/cloak-crypto';

import type { ServedEntry } from '../api/shapes.ts';
import { CloakVaultLogError } from '../errors/CloakVaultLogError.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { OpenVault } from './OpenVault.ts';
import { readPage, toLogEntry } from './readServedLog.ts';

/** A vault's verified log. */
export type SignedLog = Pick<OpenVault, 'id' | 'state'>;

/** Entries one page of a log brings. */
const PAGE = 100;

/**
 * The entries of a verified log in full, which the device does not keep: read again, each must hash
 * to the one it verified. Only `createdAt` is the server's word.
 */
export class SignedEntries {
  readonly #context: SessionContext;
  readonly #vault: SignedLog;
  readonly #pages = new Map<number, Promise<readonly ServedEntry[]>>();

  /**
   * @param context The session.
   * @param vault The vault, whether or not the user is still in it.
   */
  constructor(context: SessionContext, vault: SignedLog) {
    this.#context = context;
    this.#vault = vault;
  }

  /**
   * One entry.
   *
   * @param seq Its number.
   * @returns The entry.
   * @throws {CloakVaultLogError} `state_mismatch` when the server serves another one.
   */
  async at(seq: number): Promise<ServedEntry> {
    const page = await this.#page(Math.floor((seq - 1) / PAGE));
    const entry = page[(seq - 1) % PAGE];
    if (entry === undefined) throw new CloakVaultLogError(this.#vault.id, 'state_mismatch');
    return entry;
  }

  /**
   * The entries from one back to the first, a page at a time.
   *
   * @param seq The entry to start with; the last one by default.
   * @yields Entries of one page, newest first.
   */
  async *backwards(
    seq: number = logHead(this.#vault.state).seq,
  ): AsyncGenerator<readonly ServedEntry[]> {
    for (let index = Math.floor((seq - 1) / PAGE); index >= 0; index -= 1) {
      const page = await this.#page(index);
      yield page.filter((entry) => entry.seq <= seq).reverse();
    }
  }

  /** The entries of a page, read once. */
  #page(index: number): Promise<readonly ServedEntry[]> {
    const read = this.#pages.get(index) ?? this.#read(index * PAGE);
    this.#pages.set(index, read);
    return read;
  }

  /** Reads the entries after one and compares each with the verified log. */
  async #read(afterSeq: number): Promise<readonly ServedEntry[]> {
    const { id, state } = this.#vault;
    const expected = state.points.slice(afterSeq, afterSeq + PAGE);
    const entries: ServedEntry[] = [];
    while (entries.length < expected.length) {
      const { items } = await readPage(this.#context.api, id, afterSeq + entries.length);
      // Entries made since the log was verified are not part of it.
      const next = items.slice(0, expected.length - entries.length);
      const isVerified = next.every((entry, index) => {
        const { seq, hash } = expected[entries.length + index] ?? {};
        const linked = toLogEntry(id, entry, state.points[entry.seq - 2]?.hash);
        return entry.seq === seq && hash !== undefined && equalBytes(entryHash(linked), hash);
      });
      if (next.length === 0 || !isVerified) throw new CloakVaultLogError(id, 'state_mismatch');
      entries.push(...next);
    }
    return entries;
  }
}
