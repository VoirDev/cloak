import {
  addedBy,
  equalBytes,
  logHead,
  memberSince,
  membershipAt,
  trustedKeys,
  type VaultLogState,
} from '@voirdev/cloak-crypto';

import type { Self } from '../account/Self.ts';
import { vaultBatch, type VaultView } from '../api/shapes.ts';
import { answer, type CloakApi } from '../api/transport.ts';
import { CloakAccessEndedError } from '../errors/CloakAccessEndedError.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';
import { CloakKeyChangedError } from '../errors/CloakKeyChangedError.ts';
import { CloakInputError } from '../errors/CloakInputError.ts';
import { endsSession } from '../errors/endsSession.ts';
import { CloakVaultLogError } from '../errors/CloakVaultLogError.ts';
import { isId } from '../ids.ts';
import type { LocalState, Records } from '../storage/LocalState.ts';
import type { Keyring } from '../trust/Keyring.ts';
import { PEOPLE, stopVouching } from '../trust/people.ts';
import type { ChangeRequest } from './ChangeRequest.ts';
import {
  keyHolders,
  passesThrough,
  standingAcceptance,
  viewAfter,
  type OpenVault,
} from './OpenVault.ts';
import { readServedLog, type LogStart } from './readServedLog.ts';
import {
  headRecord,
  snapshotRecord,
  vaultRecords,
  vouchingRecord,
  type VerifiedHead,
} from './vaultRecords.ts';

/** Most vaults one request asks about. */
const BATCH = 100;

/** How often a vault is read over because another session or a newer key version moved it. */
const READS = 3;

/** What reading a vault gave. */
export type VaultReading =
  | {
      /** The user is in it, and its log holds. */
      readonly status: 'open';
      /** The vault. */
      readonly vault: OpenVault;
    }
  | {
      /** Its verified log ends the user's access. */
      readonly status: 'ended';
      /** The verified log. */
      readonly state: VaultLogState;
      /** What to throw. */
      readonly error: CloakAccessEndedError;
    }
  | {
      /** It did not open. */
      readonly status: 'failed';
      /** What to throw. */
      readonly error: unknown;
    };

/** A vault as one request serves it. */
interface ServedVault {
  /** The server's view; absent when it says that the user cannot see the vault. */
  readonly view?: VaultView | undefined;
  /** The first page of its log after the start. */
  readonly log?: Parameters<typeof readServedLog>[3];
}

/** What a vault book works with. */
export interface VaultBookOptions {
  /** HTTP client. */
  readonly api: CloakApi;
  /** People's keys. */
  readonly keyring: Keyring;
  /** The user's records. */
  readonly local: LocalState;
  /** The user. */
  readonly self: Self;
}

/**
 * Reads and verifies vaults (`PROTOCOL.md` §7.6, §15). Each read asks the server anew and continues
 * the log from what this device verified before. What it learned is kept, and the people in it are
 * pinned, only for a vault the user accepted; one they have not leaves nothing on the device.
 */
export class VaultBook {
  readonly #options: VaultBookOptions;
  /** Logs this session verified, by vault, so it reads neither them nor their record again. */
  readonly #seen = new Map<string, VaultLogState>();
  /** Those of them that were invitations, which the server shows only until they end. */
  readonly #invitations = new Set<string>();

  /** @param options What to work with. */
  constructor(options: VaultBookOptions) {
    this.#options = options;
  }

  /**
   * Reads vaults up to the server's current head.
   *
   * @param vaultIds The vaults.
   * @param refresh Whether to learn first of newer keys of the members this device knows.
   * @returns What each gave; one that does not open keeps no other from opening.
   * @throws {CloakInputError} for an id that is none; nothing is sent.
   * @throws whatever else leaves no vault readable, such as `network_error`.
   */
  async readAll(
    vaultIds: Iterable<string>,
    refresh = false,
  ): Promise<ReadonlyMap<string, VaultReading>> {
    const readings = new Map<string, VaultReading>();
    const unique = [...new Set(vaultIds)];
    unique.forEach(requireVaultId);
    for (let index = 0; index < unique.length; index += BATCH) {
      const batch = unique.slice(index, index + BATCH);
      const starts: LogStart[] = [];
      for (const vaultId of batch) starts.push(await this.#start(vaultId));
      const known = starts.flatMap(({ from }) => [...(from?.members.keys() ?? [])]);
      await this.#loadKnown(known, refresh);
      const served = await this.#ask(batch, starts);
      for (const [position, vaultId] of batch.entries())
        readings.set(vaultId, await this.#read(vaultId, starts[position], served[position]));
    }
    return readings;
  }

  /**
   * Reads one vault the user is in.
   *
   * @param vaultId The vault.
   * @param refresh As for {@link VaultBook.readAll}.
   * @returns The vault.
   * @throws what kept it from opening.
   */
  async open(vaultId: string, refresh = false): Promise<OpenVault> {
    return openedBy((await this.readAll([vaultId], refresh)).get(vaultId));
  }

  /**
   * Reads vaults that all have to open.
   *
   * @param vaultIds The vaults.
   * @param refresh As for {@link VaultBook.readAll}.
   * @returns The vaults by id, in the order given.
   * @throws what kept the first one from opening.
   */
  async openAll(
    vaultIds: Iterable<string>,
    refresh = false,
  ): Promise<ReadonlyMap<string, OpenVault>> {
    const vaults = new Map<string, OpenVault>();
    for (const [vaultId, reading] of await this.readAll(vaultIds, refresh))
      vaults.set(vaultId, openedBy(reading));
    return vaults;
  }

  /**
   * Takes in a request of the user's that was applied. Its entries were judged when they were signed,
   * so the vault is known without asking for it again (`PROTOCOL.md` §12.0 rule 4).
   *
   * @param request The request.
   * @param before The server's view of the vault before it; absent for a new vault.
   * @returns What the vault is after it.
   */
  async applied(request: ChangeRequest, before?: VaultView): Promise<VaultReading> {
    const { vaultId, state } = request;
    const { head } = await this.#start(vaultId);
    if (head === undefined || passesThrough(state, head)) {
      const view = viewAfter(request, this.#options.self.userId, before);
      const reading = await this.#settle(vaultId, state, view, { head }, false);
      if (reading !== undefined) return reading;
    }
    // Another session read further meanwhile.
    const now = (await this.readAll([vaultId])).get(vaultId);
    if (now === undefined) throw new RangeError('The vault was not read');
    return now;
  }

  /**
   * Drops everything the device keeps of a vault, the verified head too, on the user's say-so
   * (`PROTOCOL.md` §15). It reads no record of the vault, since one that no longer opens is a reason
   * to forget it.
   *
   * @param vaultId The vault.
   * @throws {CloakInputError} for an id that is none.
   */
  async forget(vaultId: string): Promise<void> {
    requireVaultId(vaultId);
    const { local } = this.#options;
    const people = (await local.names(PEOPLE)).map((name) => name.slice(PEOPLE.length));
    await local.change(async (records) => {
      await dropVault(records, vaultId, people);
      await records.delete(headRecord(vaultId));
    });
    this.#seen.delete(vaultId);
  }

  /**
   * Learns of newer keys of known members. One whose keys alarm fails only their own vaults: judging
   * those asks about the person again, and alarms unless the answer holds by then.
   */
  async #loadKnown(userIds: readonly string[], refresh: boolean): Promise<void> {
    try {
      await this.#options.keyring.load(userIds, refresh);
    } catch (error: unknown) {
      if (!(error instanceof CloakKeyChangedError)) throw error;
    }
  }

  /** Where reading a vault starts: the newest log this session or device verified. */
  async #start(vaultId: string): Promise<LogStart> {
    const { local } = this.#options;
    const head = await local.read(headRecord(vaultId));
    const fits = (state: VaultLogState | undefined): state is VaultLogState =>
      state !== undefined &&
      (head === undefined || state.points.length < head.seq || passesThrough(state, head));
    const seen = this.#seen.get(vaultId);
    if (fits(seen) && seen.points.length >= (head?.seq ?? 0)) return { head, from: seen };
    // An older copy that a store put back may lie before the head, or on another history.
    const kept = await local.read(snapshotRecord(vaultId));
    return { head, from: fits(kept) ? kept : undefined };
  }

  /** Asks for vaults, each with the log after its start. Every one must be answered, in order. */
  async #ask(
    vaultIds: readonly string[],
    starts: readonly LogStart[],
  ): Promise<readonly ServedVault[]> {
    const items = vaultIds.map((vaultId, position) => {
      const afterSeq = starts[position]?.from?.points.length ?? 0;
      return { vaultId, ...(afterSeq === 0 ? {} : { afterSeq }) };
    });
    const { items: served } = await answer(
      this.#options.api.POST('/vaults/batch-get', { body: { items } }),
      vaultBatch,
    );
    return vaultIds.map((vaultId, position) => {
      const item = served[position];
      const isWhole =
        item?.vaultId === vaultId &&
        served.length === vaultIds.length &&
        item.found === (item.vault !== undefined) &&
        item.found === (item.log !== undefined) &&
        (item.vault === undefined || item.vault.id === vaultId);
      if (!isWhole) throw new CloakApiError(200, undefined);
      return { view: item.vault, log: item.log };
    });
  }

  /** Reads one vault from what the server served, over again when something moved meanwhile. */
  async #read(
    vaultId: string,
    start: LogStart = {},
    served: ServedVault = {},
  ): Promise<VaultReading> {
    try {
      let from = start;
      let given = served;
      for (let attempt = 1; ; attempt += 1) {
        const reading = await this.#judge(vaultId, from, given, attempt >= READS);
        if (reading !== undefined) return reading;
        from = await this.#start(vaultId);
        const [again] = await this.#ask([vaultId], [from]);
        given = again ?? {};
      }
    } catch (error: unknown) {
      if (endsSession(error)) throw error;
      return { status: 'failed', error };
    }
  }

  /**
   * Judges one served vault; `undefined` asks for another read, because an answer older than the
   * device's records proves nothing (§15 rule 3).
   */
  async #judge(
    vaultId: string,
    start: LogStart,
    { view, log }: ServedVault,
    isLast: boolean,
  ): Promise<VaultReading | undefined> {
    // A former member may still read the log up to where they left, to verify how that happened.
    if (view === undefined && start.head === undefined && start.from === undefined)
      throw notVisible(vaultId);
    const result = await readServedLog(this.#options, vaultId, start, log).catch(
      (error: unknown) => {
        const isShorter = error instanceof CloakVaultLogError && error.reason === 'rollback';
        if (view !== undefined || !isShorter || !this.#invitations.delete(vaultId)) throw error;
        // One that ended leaves a former member the log up to where they had left before it (§12.4).
        this.#seen.delete(vaultId);
        return undefined;
      },
    );
    if (result === undefined) return undefined;
    if (!result.ok) throw new CloakVaultLogError(vaultId, result.reason, result.failSeq);
    const { state } = result;
    if (start.head !== undefined && !passesThrough(state, start.head))
      throw new CloakVaultLogError(vaultId, 'rollback');
    return this.#settle(vaultId, state, view, start, isLast);
  }

  /** Decides what a verified log and the server's view say of the user, and keeps it. */
  async #settle(
    vaultId: string,
    state: VaultLogState,
    view: VaultView | undefined,
    start: LogStart,
    isLast: boolean,
  ): Promise<VaultReading | undefined> {
    const { keyring, local, self } = this.#options;
    await keyring.load(state.members.keys());
    const me = state.members.get(self.userId);
    if (state.deleted || me === undefined) return this.#end(vaultId, state, start);
    const holders = keyHolders(state);
    await keyring.load(holders.keys());
    if (view === undefined) {
      // A departure is a signed fact; a server that only claims one shows a log without it.
      if (!isLast) return undefined;
      throw new CloakVaultLogError(vaultId, 'state_mismatch');
    }
    requireAgreement(state, view, self.userId);
    if (keyring.trust.chainsOf(self.userId).length === 0 || me.keyVersion > self.keyVersion)
      throw new CloakVaultLogError(vaultId, 'unverified_keys');
    const acceptance = standingAcceptance(state, view, self.chain);
    // An invitation made for keys the user has replaced ended with them (§12.4).
    if (me.keyVersion < self.keyVersion && acceptance === undefined) throw notVisible(vaultId);
    // Only new entries are judged by the keys trusted now; a member kept from before may not hold, or
    // have new keys that only another tab has read.
    const unknown = (): readonly string[] =>
      [...state.members].flatMap(([userId, member]) =>
        trustedKeys(keyring.trust, userId, member) === undefined ? [userId] : [],
      );
    await keyring.load(unknown(), true);
    if (unknown().length > 0) throw new CloakVaultLogError(vaultId, 'unverified_keys');
    const impostors = (): ReadonlySet<string> =>
      new Set(
        [...holders].flatMap(([userId, held]) =>
          held.some(({ keysDigest }) => keyring.isFalse(userId, keysDigest)) ? [userId] : [],
        ),
      );
    // Another tab may have shown somebody to be false since this one loaded them (§9).
    const isMarked = (await local.read(vouchingRecord(vaultId)))?.heldFalseKeys === true;
    if (isMarked && impostors().size === 0) await keyring.load(holders.keys(), true);
    const falseKeyHolders = impostors();
    const vault: OpenVault = {
      id: vaultId,
      state,
      view,
      me,
      acceptance,
      accepted: acceptance?.keyVersion === self.keyVersion,
      falseMembers: new Set([...falseKeyHolders].filter((userId) => state.members.has(userId))),
      falseKeyHolders,
    };
    // Removed and invited again since: what the device kept belongs to a membership that ended (§15).
    const since = memberSince(state, self.userId) ?? 0;
    if (acceptance === undefined && start.head !== undefined && start.head.seq < since)
      await local.change(async (records) => {
        // Another session may have accepted the new one by now.
        const head = await records.get(headRecord(vaultId));
        if (head !== undefined && head.seq < since)
          await dropVault(records, vaultId, state.history.keys());
      });
    // Replaced keys vouch for nothing, so what a vault shows under them is not kept.
    if (vault.accepted && !(await this.#keep(vault, start))) {
      if (!isLast) return undefined;
      // The vault moved during every read. A lie would have failed against the newer records above.
      const detail = 'Other sessions keep changing the vault';
      throw new CloakApiError(409, { code: 'vault_changed', detail, vaultId });
    }
    this.#seen.set(vaultId, state);
    if (acceptance === undefined) this.#invitations.add(vaultId);
    else this.#invitations.delete(vaultId);
    return { status: 'open', vault };
  }

  /**
   * Keeps what a vault the user accepted showed, and lets it vouch for its members (§9).
   *
   * @returns Whether the records still stood behind this read; otherwise nothing is kept.
   */
  async #keep(vault: OpenVault, start: LogStart): Promise<boolean> {
    const { local, keyring } = this.#options;
    const { id, state } = vault;
    const { seq, hash } = logHead(state);
    return local.change(async (records) => {
      const head = await records.get(headRecord(id));
      const isSame = start.head === undefined ? head === undefined : isHead(head, start.head);
      if (!isSame && (head === undefined || !passesThrough(state, head))) return false;
      const isLonger = head === undefined || head.seq < seq;
      if (isLonger || (await records.get(snapshotRecord(id)))?.points.length !== seq)
        await records.set(snapshotRecord(id), state);
      if (isLonger) await records.set(headRecord(id), { seq, hash });

      const before = await records.get(vouchingRecord(id));
      const heldFalseKeys = before?.heldFalseKeys === true || vault.falseMembers.size > 0;
      const vouches = !heldFalseKeys;
      if (!vouches) await stopVouching(records, id, state.history.keys());
      // Everyone in it every time: a crash or the store may have lost a pin.
      if (vouches) await keyring.vouch(records, id, state.members.keys());
      const isKept = before?.vouches === vouches && before.heldFalseKeys === heldFalseKeys;
      if (!isKept) await records.set(vouchingRecord(id), { vouches, heldFalseKeys });
      return true;
    });
  }

  /**
   * Lets a vault vouch again on this device once the user, shown its members, accepts it anew: a
   * confirmed fingerprint had shown one of them to be false, and they are removed now (§9).
   *
   * @param vaultId The vault, just read, without false members.
   */
  async trustAgain(vaultId: string): Promise<void> {
    await this.#options.local.change(async (records) => {
      const kept = await records.get(vouchingRecord(vaultId));
      if (kept?.heldFalseKeys === true)
        await records.set(vouchingRecord(vaultId), {
          ...kept,
          vouches: false,
          heldFalseKeys: false,
        });
    });
  }

  /** The user is out of the vault, or it is gone: a signed fact, so its records go (§15). */
  async #end(vaultId: string, state: VaultLogState, start: LogStart): Promise<VaultReading> {
    const { keyring, local, self } = this.#options;
    const departure = state.history.get(self.userId)?.at(-1);
    const end = state.deleted ? logHead(state) : state.points[(departure?.seq ?? 0) - 1];
    if (end === undefined) throw new CloakVaultLogError(vaultId, 'state_mismatch');
    const { authorUserId } = end;
    await keyring.load([authorUserId]);
    const { seq, hash } = logHead(state);
    await local.change(async (records) => {
      await dropVault(records, vaultId, state.history.keys());
      const head = await records.get(headRecord(vaultId));
      if (start.head !== undefined && head !== undefined && head.seq < seq)
        await records.set(headRecord(vaultId), { seq, hash });
    });
    this.#seen.delete(vaultId);
    const isOwn = authorUserId === self.userId;
    const reason = state.deleted ? 'vault_deleted' : isOwn ? 'left' : 'removed';
    const error = new CloakAccessEndedError(vaultId, reason, keyring.hostIdOf(authorUserId));
    return { status: 'ended', state, error };
  }
}

/**
 * The vault a reading opened.
 *
 * @param reading What reading the vault gave; `undefined` only by a mistake of the caller.
 * @returns The vault.
 * @throws what kept it from opening.
 */
export function openedBy(reading: VaultReading | undefined): OpenVault {
  if (reading === undefined) throw new RangeError('The vault was not read');
  if (reading.status !== 'open') throw reading.error;
  return reading.vault;
}

/**
 * Drops a vault's records; it vouches for nobody among [people] any more. The caller decides about its
 * head.
 */
async function dropVault(
  records: Records,
  vaultId: string,
  people: Iterable<string>,
): Promise<void> {
  await stopVouching(records, vaultId, people);
  await records.deleteAll(vaultRecords(vaultId));
}

/** Whether a kept head is the one read before. */
function isHead(head: VerifiedHead | undefined, other: VerifiedHead): boolean {
  return head?.seq === other.seq && equalBytes(head.hash, other.hash);
}

/** The refusal of a vault the user cannot see, as the server itself answers. */
function notVisible(vaultId: string): CloakApiError {
  const detail = 'The vault is not visible';
  return new CloakApiError(404, { code: 'not_found', detail, vaultId });
}

/** Holds the server's view against the log as of the view's own head (`docs/client.md`). */
function requireAgreement(state: VaultLogState, view: VaultView, userId: string): void {
  const point = state.points[view.logSeq - 1];
  const head = logHead(state);
  const isLatest = view.logSeq === head.seq;
  const agrees =
    point !== undefined &&
    equalBytes(point.hash, view.logHeadHash) &&
    point.keyVersion === view.keyVersion &&
    membershipAt(state, userId, view.logSeq)?.role === view.role &&
    view.kind === state.kind &&
    view.createdByUserId === state.points[0]?.authorUserId &&
    !view.deleted &&
    (!isLatest ||
      view.addedByUserId === undefined ||
      view.addedByUserId === addedBy(state, userId));
  if (!agrees) throw new CloakVaultLogError(state.vaultId, 'state_mismatch');
}

/** Requires that an id is one, so that a misspelled one is never taken for a vault the user is not in. */
function requireVaultId(vaultId: string): void {
  if (!isId(vaultId)) throw new CloakInputError('A vault id is a lowercase UUID');
}
