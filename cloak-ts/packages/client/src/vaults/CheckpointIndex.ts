import {
  judgingCheckpoints,
  openCheckpoint,
  toBase64Url,
  type CheckpointContents,
  type CheckpointLeaf,
  type CheckpointRecord,
  type VaultLogState,
} from '@voirdev/cloak-crypto';

import { leafPage, type Limits } from '../api/shapes.ts';
import { answer, type CloakApi } from '../api/transport.ts';
import { CloakVaultLogError } from '../errors/CloakVaultLogError.ts';

/** Leaves per page: the API's index page size. */
const PAGE = 1000;

/** Most leaves kept in memory; the lists used longest ago go first. */
const MAX_KEPT_LEAVES = 500_000;

/**
 * What the checkpoints of the vaults a session reads hold (`PROTOCOL.md` §7.5). A leaf list is read
 * whole and must give the signed root. A checkpoint never changes, so an opened one is kept, by its
 * vault, entry and root: a vault forgotten and verified again on another history can carry another
 * checkpoint at the same entry.
 */
export class CheckpointIndex {
  readonly #api: CloakApi;
  readonly #limits: () => Promise<Limits>;
  /** Opened checkpoints, the one used last at the end. */
  readonly #opened = new Map<string, CheckpointContents>();
  #keptLeaves = 0;

  /**
   * @param api HTTP client.
   * @param limits The server's limits, which bound a leaf list.
   */
  constructor(api: CloakApi, limits: () => Promise<Limits>) {
    this.#api = api;
    this.#limits = limits;
  }

  /**
   * Drops what is kept about a vault's checkpoints, for a vault the session forgets.
   *
   * @param vaultId The vault.
   */
  forget(vaultId: string): void {
    for (const key of [...this.#opened.keys()]) if (key.startsWith(`${vaultId}/`)) this.#drop(key);
  }

  /**
   * Opens the checkpoints that judge what cites a head (§8.4 rule 4).
   *
   * @param state The vault's verified log.
   * @param logSeq The head.
   * @returns What they hold, by the entry that carries each; empty when none was made since.
   * @throws {CloakVaultLogError} `bad_checkpoint` when a list does not give the signed root.
   */
  async judging(
    state: VaultLogState,
    logSeq: number,
  ): Promise<ReadonlyMap<number, CheckpointContents>> {
    const judging = judgingCheckpoints(state, logSeq);
    const contents = new Map<number, CheckpointContents>();
    for (const checkpoint of state.checkpoints)
      if (checkpoint.seq === judging?.first || checkpoint.seq === judging?.latest)
        contents.set(checkpoint.seq, await this.open(state.vaultId, checkpoint));
    return contents;
  }

  /**
   * Opens one checkpoint.
   *
   * @param vaultId The vault.
   * @param checkpoint The checkpoint, from the vault's verified log.
   * @returns What it holds.
   * @throws {CloakVaultLogError} as {@link CheckpointIndex.judging}.
   */
  async open(vaultId: string, checkpoint: CheckpointRecord): Promise<CheckpointContents> {
    const key = `${vaultId}/${String(checkpoint.seq)}/${toBase64Url(checkpoint.root)}`;
    const kept = this.#opened.get(key);
    const contents = kept ?? (await this.#read(vaultId, checkpoint));
    this.#drop(key);
    this.#opened.set(key, contents);
    this.#keptLeaves += contents.leaves.length;
    for (const oldest of [...this.#opened.keys()]) {
      if (this.#keptLeaves <= MAX_KEPT_LEAVES || oldest === key) break;
      this.#drop(oldest);
    }
    return contents;
  }

  /** Reads a checkpoint's whole leaf list. The server picks the pages, so each is bounded. */
  async #read(vaultId: string, { seq, root }: CheckpointRecord): Promise<CheckpointContents> {
    const { maxSectionsPerVault } = await this.#limits();
    const leaves: CheckpointLeaf[] = [];
    let size: number | undefined;
    let cursor: string | undefined;
    do {
      const query = { limit: PAGE, ...(cursor === undefined ? {} : { cursor }) };
      const page = await answer(
        this.#api.GET('/vaults/{vaultId}/checkpoints/{seq}/leaves', {
          params: { path: { vaultId, seq }, query },
        }),
        leafPage,
      );
      size ??= page.size;
      cursor = page.nextCursor;
      leaves.push(...page.leaves);
      const isHonest =
        page.checkpointSeq === seq &&
        page.size === size &&
        size <= maxSectionsPerVault &&
        leaves.length <= size &&
        (cursor === undefined || page.leaves.length > 0);
      if (!isHonest) throw new CloakVaultLogError(vaultId, 'state_mismatch');
    } while (cursor !== undefined);
    const contents = openCheckpoint(leaves, root);
    if (contents === undefined) throw new CloakVaultLogError(vaultId, 'bad_checkpoint', seq);
    return contents;
  }

  /** Drops one opened checkpoint, if it is there. */
  #drop(key: string): void {
    this.#keptLeaves -= this.#opened.get(key)?.leaves.length ?? 0;
    this.#opened.delete(key);
  }
}
