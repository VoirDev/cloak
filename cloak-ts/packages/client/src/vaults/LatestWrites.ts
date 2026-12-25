import { checkBeforeCheckpoint, checkpointRoot, type CheckpointLeaf } from '@voirdev/cloak-crypto';

import { headerPage, type ServedEnd, type ServedHeader } from '../api/shapes.ts';
import { answer } from '../api/transport.ts';
import { CloakVaultLogError } from '../errors/CloakVaultLogError.ts';
import { FeedRead } from '../sections/FeedRead.ts';
import { hashed, recordsOf } from '../sections/judgeWrites.ts';
import { placeKey, placeOf, readMarks } from '../sections/sectionMarks.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { OpenVault } from './OpenVault.ts';

/** Headers one page brings: the API's index page size. */
const PAGE = 1000;

/**
 * The latest writes of a vault, as an action reads them to sign a checkpoint over them (`PROTOCOL.md`
 * §7.5) or to list who wrote. It reads headers, never ciphertext, and keeps them while the action
 * lasts, so building a checkpoint again reads only what was written since.
 */
export class LatestWrites {
  readonly #context: SessionContext;
  readonly #vaultId: string;
  readonly #writes = new Map<string, ServedHeader>();
  readonly #ended = new Map<string, ServedEnd>();
  #through = 0;

  /**
   * @param context The session.
   * @param vaultId The vault.
   */
  constructor(context: SessionContext, vaultId: string) {
    this.#context = context;
    this.#vaultId = vaultId;
  }

  /** The latest write of each section, deletions too, none of a node that ended. */
  get writes(): readonly ServedHeader[] {
    return [...this.#writes.values()];
  }

  /** The ends of nodes. */
  get ended(): readonly ServedEnd[] {
    return [...this.#ended.values()];
  }

  /** The change number these writes cover. */
  get through(): number {
    return this.#through;
  }

  /** Reads what changed since the last read. */
  async refresh(): Promise<void> {
    const { api } = this.#context;
    const read = await this.#continue();
    for (let isDone = false; !isDone;) {
      const query = { limit: PAGE, ...(read.after === 0 ? {} : { afterChange: read.after }) };
      const page = await answer(
        api.GET('/vaults/{vaultId}/section-headers', {
          params: { path: { vaultId: this.#vaultId }, query },
        }),
        headerPage,
      );
      isDone = read.take(page);
      this.#add(page, read.after);
    }
  }

  /**
   * Takes in what a refused rotation says was written meanwhile, which spares asking for it.
   *
   * @param changes The `changes` of the refusal, not checked yet.
   * @returns Whether nothing is left to ask for.
   */
  async take(changes: unknown): Promise<boolean> {
    const page = headerPage.safeParse(changes);
    if (!page.success) return false;
    const read = await this.#continue();
    const isDone = read.take(page.data);
    this.#add(page.data, read.after);
    return isDone;
  }

  /**
   * The checkpoint over these writes, once they were held against the vault's last checkpoint and
   * what this device saw.
   *
   * @param vault The verified vault.
   * @returns The root to sign.
   * @throws {CloakVaultLogError} `rollback` when the server turns the vault back in time.
   */
  async checkpoint(vault: OpenVault): Promise<Uint8Array> {
    // Another session may have seen something newer after these were read (§15 rule 3).
    if ((await this.#check(vault)) !== undefined) {
      await this.refresh();
      const refusal = await this.#check(vault);
      if (refusal !== undefined)
        throw new CloakVaultLogError(vault.id, refusal === 'rollback' ? refusal : 'state_mismatch');
    }
    const leaves = this.writes
      .filter(({ deleted }) => !deleted)
      .map(({ nodeId, sectionName, dataVersion, writeHash }): CheckpointLeaf => ({
        nodeId,
        sectionName,
        dataVersion,
        writeHash,
      }));
    const { maxSectionsPerVault } = await this.#context.server.limits();
    // More than a vault may hold would be a checkpoint no reader accepts.
    if (leaves.length > maxSectionsPerVault)
      throw new CloakVaultLogError(vault.id, 'state_mismatch');
    return checkpointRoot(leaves);
  }

  /** Compares the writes with what is known (§7.5). */
  async #check(vault: OpenVault): Promise<'rollback' | 'malformed' | undefined> {
    const { checkpoints } = this.#context;
    const { state } = vault;
    const last = state.checkpoints.at(-1);
    const marks = await readMarks(recordsOf(this.#context, vault), state);
    return checkBeforeCheckpoint({
      last: last && { seq: last.seq, contents: await checkpoints.open(vault.id, last) },
      writes: this.writes,
      ends: this.ended.map(({ nodeId, deletion }) => ({ nodeId, logSeq: deletion?.logSeq })),
      marks: [...marks.sections].map(([key, mark]) => ({ ...mark, ...placeOf(key) })),
      deletedNodes: marks.ended,
    });
  }

  /** Starts a read of what follows. */
  async #continue(): Promise<FeedRead> {
    return new FeedRead(this.#vaultId, this.#through, await this.#context.server.limits());
  }

  /** Adds a page. */
  #add(
    { items, ended }: Pick<ReturnType<typeof headerPage.parse>, 'items' | 'ended'>,
    through: number,
  ): void {
    for (const header of items) this.#writes.set(placeKey(header), hashed(header));
    for (const end of ended) this.#ended.set(end.nodeId, end);
    for (const [key, { nodeId }] of this.#writes)
      if (this.#ended.has(nodeId)) this.#writes.delete(key);
    this.#through = through;
  }
}
