import type * as z from 'zod';

import type { headerPage, Limits, sectionPage } from '../api/shapes.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';
import { CloakVaultLogError } from '../errors/CloakVaultLogError.ts';
import { placeKey } from './sectionMarks.ts';

/** A page of a vault's change feed, with or without ciphertext. */
export type FeedPage = z.output<typeof headerPage> | z.output<typeof sectionPage>;

/** How many more pages a read takes while others go on writing. */
const MOST_CHASED = 20;

/**
 * One read of a vault's change feed across its pages (`PROTOCOL.md` §12.5). The server picks every
 * page, so it could keep a reader paging forever or make it hold without bound; this holds each page
 * to what an honest feed does:
 *
 * - it covers the changes right after the previous page;
 * - the read ends at the latest change number of the vault, which later pages may not lower. What is
 *   written meanwhile moves there, so the read goes on past the number the first page named, but only
 *   for a few pages;
 * - up to the first number each section's latest write and each node's end comes once, so no read lists
 *   more of them than a vault stores;
 * - a page carries at most one page's budget of ciphertext (`maxPageBytes`);
 * - a page that does not end the read brings a write or an end.
 */
export class FeedRead {
  readonly #vaultId: string;
  readonly #limits: Limits;
  /** The change number the next page follows. */
  #after: number;
  /** The vault's latest change number, as the first page named it. */
  #target: number | undefined;
  /** The one the last page named. */
  #last = 0;
  /** Pages read past the first number that did not end the read. */
  #chased = 0;
  /** Sections whose latest write came and nodes whose end did, up to the first number. */
  readonly #listed = new Set<string>();

  /**
   * @param vaultId The vault.
   * @param afterChange The change number the read follows; 0 for everything.
   * @param limits The server's limits.
   */
  constructor(vaultId: string, afterChange: number, limits: Limits) {
    this.#vaultId = vaultId;
    this.#after = afterChange;
    this.#limits = limits;
  }

  /** The change number the next page must follow. */
  get after(): number {
    return this.#after;
  }

  /**
   * Takes in the page read after {@link FeedRead.after}.
   *
   * @param page The page.
   * @returns Whether the read is complete.
   * @throws {CloakVaultLogError} `state_mismatch` when the page is not one an honest feed serves.
   * @throws {CloakApiError} `vault_changed` when others write faster than this reads.
   */
  take(page: FeedPage): boolean {
    const { items, ended, throughChangeSeq: through, lastChangeSeq: last } = page;
    this.#target ??= last;
    const target = this.#target;
    const isDone = through === last;
    if (!isDone && through >= target) this.#chased += 1;
    const isInRange = ({ changeSeq }: { readonly changeSeq: number }): boolean =>
      changeSeq > this.#after && changeSeq <= through;
    const isNew = (key: string, changeSeq: number): boolean => {
      if (changeSeq > target) return true;
      const before = this.#listed.size;
      return this.#listed.add(key).size > before;
    };
    const ciphertext = items.reduce(
      (total, item) => total + ('ciphertext' in item ? item.ciphertext.length : 0),
      0,
    );
    const isHonest =
      last >= Math.max(target, this.#last) &&
      through <= last &&
      (through > this.#after || through === last) &&
      items.every((item) => item.vaultId === this.#vaultId && isInRange(item)) &&
      ended.every(isInRange) &&
      items.every((item) => isNew(placeKey(item), item.changeSeq)) &&
      ended.every((end) => isNew(end.nodeId, end.changeSeq)) &&
      this.#listed.size <= this.#limits.maxStoredEntriesPerVault &&
      ciphertext <= this.#limits.maxPageBytes &&
      (isDone || items.length + ended.length > 0);
    if (!isHonest) throw new CloakVaultLogError(this.#vaultId, 'state_mismatch');
    if (this.#chased > MOST_CHASED) {
      const detail = 'The vault is changing faster than it can be read';
      throw new CloakApiError(409, { code: 'vault_changed', detail, vaultId: this.#vaultId });
    }
    this.#after = through;
    this.#last = last;
    return isDone;
  }
}
