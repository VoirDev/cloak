import type { VaultKind } from './logEntries.ts';
import type {
  CheckpointRecord,
  LogPoint,
  Membership,
  MembershipChange,
  VaultLogState,
} from './logState.ts';

/**
 * The state of a log while its entries are applied. It copies what it continues once, then changes
 * in place, so a refused log leaves the snapshot it started from untouched.
 */
export class LogDraft {
  /** The vault. */
  readonly vaultId: string;
  /** Its kind, once `vault_created` is applied. */
  kind: VaultKind | undefined;
  /** One point per entry. */
  readonly points: LogPoint[];
  /** The checkpoints. */
  readonly checkpoints: CheckpointRecord[];
  /** Key commitment of every version. */
  readonly commitments: Map<number, Uint8Array>;
  /** Whether a rotation is due. */
  rotationDue: boolean;
  /** Whether the vault was deleted. */
  deleted: boolean;
  readonly #members: Map<string, Membership>;
  readonly #history: Map<string, readonly MembershipChange[]>;
  /** Histories already copied, which may change in place. */
  readonly #ownHistories = new Map<string, MembershipChange[]>();

  /**
   * @param vaultId The vault.
   * @param from The snapshot to continue; absent to start at `seq` 1.
   */
  constructor(vaultId: string, from: VaultLogState | undefined) {
    this.vaultId = vaultId;
    this.kind = from?.kind;
    this.points = [...(from?.points ?? [])];
    this.checkpoints = [...(from?.checkpoints ?? [])];
    this.commitments = new Map(from?.commitments);
    this.rotationDue = from?.rotationDue ?? false;
    this.deleted = from?.deleted ?? false;
    this.#members = new Map(from?.members);
    this.#history = new Map(from?.history);
  }

  /** The `seq` of the entry being applied. */
  get nextSeq(): number {
    return this.points.length + 1;
  }

  /** Members now. */
  get members(): ReadonlyMap<string, Membership> {
    return this.#members;
  }

  /** Every membership change so far, by user. */
  get history(): ReadonlyMap<string, readonly MembershipChange[]> {
    return this.#history;
  }

  /** Changes a user's membership by the entry being applied; `undefined` ends it. */
  setMember(userId: string, membership: Membership | undefined): void {
    if (membership === undefined) this.#members.delete(userId);
    else this.#members.set(userId, membership);
    let changes = this.#ownHistories.get(userId);
    if (changes === undefined) {
      changes = [...(this.#history.get(userId) ?? [])];
      this.#ownHistories.set(userId, changes);
      this.#history.set(userId, changes);
    }
    changes.push({ seq: this.nextSeq, membership });
  }

  /** The verified state. */
  toState(): VaultLogState {
    if (this.kind === undefined) throw new RangeError('A verified log starts with vault_created');
    return {
      vaultId: this.vaultId,
      kind: this.kind,
      points: this.points,
      members: this.#members,
      history: this.#history,
      checkpoints: this.checkpoints,
      commitments: this.commitments,
      rotationDue: this.rotationDue,
      deleted: this.deleted,
    };
  }
}
