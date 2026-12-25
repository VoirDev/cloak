import { fingerprint, type VaultKind } from '@voirdev/cloak-crypto';

import { deleteAccount, type DeletionProgress } from './account/deleteAccount.ts';
import { readIdentity, recoverySeed } from './account/ownIdentity.ts';
import { closeContext, createContext, type OpenedAccount } from './createContext.ts';
import { CloakApiError, isCloakApiError } from './errors/CloakApiError.ts';
import {
  CloakSessionClosedError,
  type CloakSessionClosedReason,
} from './errors/CloakSessionClosedError.ts';
import { CloakSessionOutdatedError } from './errors/CloakSessionOutdatedError.ts';
import { CloakUnlockError } from './errors/CloakUnlockError.ts';
import { namedError } from './errors/namedError.ts';
import { createNodes, type NewNode, type NewSections } from './nodes/createNodes.ts';
import { deleteNode, type DeleteNodeOptions } from './nodes/deleteNode.ts';
import type { NodeAddress } from './nodes/NodeAddress.ts';
import { readNode, readSection, type DecryptedNode } from './nodes/readNode.ts';
import type { DecryptedSection } from './sections/DecryptedSection.ts';
import {
  readChanges,
  readVault,
  type SectionChanges,
  type VaultContents,
} from './sections/readVault.ts';
import {
  writeSections,
  type SectionChange,
  type WriteSectionOptions,
} from './sections/writeSections.ts';
import { SessionGate } from './SessionGate.ts';
import { LocalStateGoneError } from './storage/LocalState.ts';
import { acceptVault } from './vaults/acceptVault.ts';
import { createVault } from './vaults/createVault.ts';
import { deleteVault } from './vaults/deleteVault.ts';
import { readHistory, type HistoryOptions, type VaultHistory } from './vaults/history.ts';
import { leaveVault } from './vaults/leaveVault.ts';
import {
  listVaults,
  type ListVaultsOptions,
  type Page,
  type VaultSummary,
} from './vaults/listVaults.ts';
import { addMember, setRole, transferOwnership, type MemberRole } from './vaults/members.ts';
import type { OpenVault } from './vaults/OpenVault.ts';
import { removeMembers, type RemovalResult } from './vaults/removeMembers.ts';
import { rotateVault } from './vaults/rotateVault.ts';
import { finishWork, unfinishedWork, type UnfinishedWork } from './vaults/unfinishedWork.ts';
import { vaultRecords } from './vaults/vaultRecords.ts';
import { describeVault, type VerifiedVault } from './vaults/VerifiedVault.ts';

/** What {@link CloakSession.openVaults} gives for one vault: it, or what kept it from opening. */
export type OpenedVault =
  | {
      /** The vault. */
      readonly vaultId: string;
      /** The verified vault. */
      readonly vault: VerifiedVault;
    }
  | {
      /** The vault. */
      readonly vaultId: string;
      /** What {@link CloakSession.openVault} would have thrown. */
      readonly error: unknown;
    };

/** What {@link CloakSession.deleteAccount} needs. */
export interface DeleteAccountOptions {
  /** The user's `CR1-` code. */
  readonly recoveryKeyCode: string;
  /** Told after each vault that was left or deleted. */
  readonly onProgress?: ((progress: DeletionProgress) => void) | undefined;
}

/**
 * An unlocked identity. People are named by host user id everywhere; every vault is verified against
 * its signed log before it is used, and every request changes one vault, whole or not at all.
 *
 * Once opened, it finishes on its own what needs no decision after a removal or a key replacement;
 * {@link CloakSession.unfinished} tells what is left.
 */
export interface CloakSession {
  /** Host user id of the signed-in user. */
  readonly userId: string;
  /** Their identity key version. */
  readonly keyVersion: number;
  /** Their own fingerprint, to show others. */
  readonly fingerprint: string;

  /**
   * Creates a vault with the user as its owner. Repeated with the same id it makes no second one.
   *
   * @param vaultId Its id from `newVaultId()`, stored in the application's own row before.
   * @param kind `personal`, the user's alone, or `shared`, which takes members. It never changes.
   */
  createVault(vaultId: string, kind: VaultKind): Promise<VerifiedVault>;

  /**
   * Verifies a vault's log and opens the vault.
   *
   * @throws {CloakAccessEndedError} when its log ends the user's access.
   * @throws {CloakVaultLogError} when its log does not verify.
   */
  openVault(vaultId: string): Promise<VerifiedVault>;

  /** Opens many vaults at once; one that does not open keeps no other from opening. */
  openVaults(vaultIds: readonly string[]): Promise<readonly OpenedVault[]>;

  /** Lists the user's vaults, or with `pending` their open invitations, by the server's word. */
  listVaults(options?: ListVaultsOptions): Promise<Page<VaultSummary>>;

  /**
   * Accepts a vault, so it vouches for its members: an invitation, or one that waits for an answer
   * after the user replaced their keys. It is the user's own decision: never call it without being
   * asked to.
   *
   * @param vault The vault as the user was shown it.
   * @throws {CloakMembersChangedError} when members or roles changed since. Nothing is signed.
   * @throws {CloakKeyUnavailableError} when the key in the invitation does not open.
   */
  acceptVault(vault: VerifiedVault): Promise<VerifiedVault>;

  /**
   * Invites a person whose fingerprint the user confirmed, or for whom an accepted vault vouches;
   * again when they replaced their keys before accepting. An invitation has no date: `removeMembers`
   * takes it back.
   *
   * @throws {CloakFingerprintRequiredError} for anyone else.
   * @throws {CloakAlreadyMemberError} when they have another role there.
   */
  addMember(vaultId: string, userId: string, role: MemberRole): Promise<VerifiedVault>;

  /**
   * Gives a member another role. One that ends their right to write also changes the vault key.
   *
   * @throws {CloakNotAMemberError} when they are no member.
   * @throws {CloakInvitationEndedError} for a stronger role, when their invitation has ended.
   */
  setRole(vaultId: string, userId: string, role: MemberRole): Promise<VerifiedVault>;

  /**
   * Removes people from vaults the user chose: first from all of them, then each gets a new key.
   *
   * @returns What was done in each vault. **Check it**: nothing is thrown for a single vault.
   */
  removeMembers(
    vaultIds: readonly string[],
    userIds: readonly string[],
  ): Promise<readonly RemovalResult[]>;

  /** Gives a vault a new key though nothing is due. */
  rotate(vaultId: string): Promise<VerifiedVault>;

  /** Leaves a vault, or declines an invitation. An owner hands it over or deletes it instead. */
  leave(vaultId: string): Promise<void>;

  /**
   * Makes a member the owner at once, and the user an admin. Only the new owner can give it back.
   *
   * @param options.recoveryKeyCode The user's `CR1-` code.
   * @throws {CloakUnlockError} `wrong_recovery_key` for another code.
   * @throws {CloakFingerprintRequiredError} unless the user confirmed their fingerprint in person.
   * @throws {CloakApiError} `not_accepted` with their `userId` when they have not accepted the vault
   *   with their current keys.
   */
  transferOwnership(
    vaultId: string,
    userId: string,
    options: { readonly recoveryKeyCode: string },
  ): Promise<VerifiedVault>;

  /**
   * Deletes a vault of the user with everything in it, for all its members. Nothing brings it back,
   * and it needs no code: ask the user first.
   */
  deleteVault(vaultId: string): Promise<void>;

  /**
   * Reads who did what in a vault, newest first.
   *
   * @throws {CloakNotAMemberError} when `by` was never in the vault.
   */
  history(vaultId: string, options: HistoryOptions): Promise<VaultHistory>;

  /** Lists what is left to do after removals and key replacements, one item for each need. */
  unfinished(): Promise<readonly UnfinishedWork[]>;

  /**
   * Tries again now to finish what needs no decision, and lists what is still left, each with the
   * error that stopped it.
   */
  settle(): Promise<readonly UnfinishedWork[]>;

  /**
   * Creates a record with its first sections. Do so only when the user makes the record, after
   * showing who reads the vault.
   *
   * @param address Where, with an id from `newNodeId()` stored in the application's own row before.
   * @throws {CloakNodeExistsError} when it exists with something else in it.
   * @throws {CloakNodeEndedError} when a record of this id was deleted or removed.
   */
  createNode(address: NodeAddress, sections: NewSections): Promise<void>;

  /** Creates many records in a vault, all of them or none. */
  createNodes(vaultId: string, nodes: readonly NewNode[]): Promise<void>;

  /** Reads a record with every section, checked. */
  readNode(address: NodeAddress): Promise<DecryptedNode>;

  /** Reads one section; `null` when it was never written. */
  readSection(address: NodeAddress, name: string): Promise<DecryptedSection | null>;

  /**
   * Saves a section.
   *
   * @returns The section as it is now, for the `basedOn` of the next change.
   * @throws {CloakConflictError} when someone changed it since the user was shown it.
   */
  writeSection(
    address: NodeAddress,
    name: string,
    options: WriteSectionOptions,
  ): Promise<DecryptedSection>;

  /**
   * Saves and deletes sections in one vault, all of them or none.
   *
   * @throws {CloakConflictError} when someone changed one since the user was shown it.
   * @throws {CloakSectionError} `last_section` when it would leave a record without any.
   */
  writeSections(
    vaultId: string,
    changes: readonly SectionChange[],
  ): Promise<readonly DecryptedSection[]>;

  /**
   * Deletes a record for good.
   *
   * @throws {CloakConflictError} when a section changed since the user was shown the record.
   */
  deleteNode(address: NodeAddress, options: DeleteNodeOptions): Promise<void>;

  /**
   * Reads every live section of a vault. What this device read before it reads from its own records.
   */
  readVault(vaultId: string): Promise<VaultContents>;

  /**
   * Reads what changed in a vault.
   *
   * @param afterChange The `lastChangeSeq` of the read before.
   */
  changes(vaultId: string, afterChange: number): Promise<SectionChanges>;

  /**
   * Drops everything this device keeps of a vault, on the user's say-so only. The device then trusts
   * the server about it as a new one would.
   */
  forgetVault(vaultId: string): Promise<void>;

  /**
   * A person's fingerprint, by the keys this device trusts or else the server serves. It proves
   * nothing until the user compared it with the person.
   */
  fingerprintOf(userId: string): Promise<string>;

  /**
   * Trusts a person's keys once the user compared the fingerprint with them, in person or from their
   * own screen. Never pass what {@link CloakSession.fingerprintOf} gave without that.
   *
   * @returns `falseIn`, the vaults where somebody else poses as this person.
   * @throws {CloakFingerprintMismatchError} when the person's keys do not have it.
   */
  confirmFingerprint(
    userId: string,
    fingerprint: string,
  ): Promise<{ readonly falseIn: readonly string[] }>;

  /**
   * Tells whether a recovery code is the user's current one. Nothing is sent.
   *
   * @throws {CloakCryptoError} `bad_code` for a mistyped one.
   */
  checkRecoveryKeyCode(recoveryKeyCode: string): Promise<boolean>;

  /**
   * Deletes the account: leaves other people's vaults and deletes the user's own, one by one, then
   * the identity. Then it drops what this device keeps for them and closes the session. Nothing
   * brings the account back; one that stopped halfway goes on when called again.
   *
   * @throws {CloakAccountNotEmptyError} while the user owns vaults with other members. Nothing is
   *   changed then.
   * @throws {CloakUnlockError} `wrong_recovery_key` for another code.
   */
  deleteAccount(options: DeleteAccountOptions): Promise<void>;

  /**
   * Closes the session: turns away new calls, aborts running ones, and overwrites its keys. A change
   * it aborted has an unknown outcome.
   */
  close(): Promise<void>;
}

/**
 * Opens a session.
 *
 * @param account Whose, and with what; the session closes its records and overwrites its keys.
 * @returns The session.
 */
export function openSession(account: OpenedAccount): CloakSession {
  const gate = new SessionGate();
  const context = createContext(account, gate.ended);
  const { api, keyring, self } = context;
  const { hostUserId, keyVersion, keys } = self;

  let closing: Promise<void> | undefined;
  let finishing: Promise<ReadonlyMap<string, unknown>> | undefined;

  /** Closes for a reason, and wipes every key once nothing uses it. */
  function close(reason: CloakSessionClosedReason): Promise<void> {
    closing ??= (async () => {
      gate.shut(new CloakSessionClosedError(reason));
      await gate.idle();
      closeContext(context);
    })();
    return closing;
  }

  /** Why the user's records are gone, though nobody took them over. */
  async function whyGone(): Promise<CloakSessionClosedReason> {
    try {
      await readIdentity(api);
    } catch (error: unknown) {
      if (isCloakApiError(error, 'identity_deleted')) return 'account_deleted';
    }
    return 'user_forgotten';
  }

  /** An error as the application sees it, closing the session when it cannot go on. */
  async function explained(error: unknown): Promise<unknown> {
    if (error instanceof LocalStateGoneError) {
      const reason = error.keysReplaced ? 'keys_replaced' : await whyGone();
      void close(reason);
      return new CloakSessionClosedError(reason);
    }
    if (error instanceof CloakSessionOutdatedError) void close('keys_replaced');
    return namedError(error, keyring);
  }

  /** Runs one call of the application. */
  async function run<T>(operation: () => Promise<T>): Promise<T> {
    try {
      return await gate.run(operation);
    } catch (error: unknown) {
      throw await explained(error);
    }
  }

  /** Runs one call that gives a vault. */
  const vaultOf = (operation: () => Promise<OpenVault>): Promise<VerifiedVault> =>
    run(async () => describeVault(context, await operation()));

  /** Runs what needs the user's recovery code, and overwrites the key it derives. */
  async function recovered<T>(code: string, use: (seed: Uint8Array) => Promise<T>): Promise<T> {
    const seed = recoverySeed(code, keys);
    try {
      return await use(seed);
    } finally {
      seed.fill(0);
    }
  }

  /** Finishes what needs no decision; calls made at once share one run. */
  function finish(): Promise<ReadonlyMap<string, unknown>> {
    finishing ??= (async () => {
      try {
        return await finishWork(context);
      } finally {
        finishing = undefined;
      }
    })();
    return finishing;
  }

  const session: CloakSession = {
    userId: hostUserId,
    keyVersion,
    fingerprint: fingerprint(keys),

    createVault: (vaultId, kind) => vaultOf(() => createVault(context, vaultId, kind)),
    openVault: (vaultId) => vaultOf(() => context.book.open(vaultId)),
    openVaults: (vaultIds) =>
      run(async () => {
        const readings = await context.book.readAll(vaultIds);
        const opened: OpenedVault[] = [];
        for (const vaultId of vaultIds) {
          const reading = readings.get(vaultId);
          if (reading?.status === 'open')
            opened.push({ vaultId, vault: await describeVault(context, reading.vault) });
          else opened.push({ vaultId, error: await explained(reading?.error) });
        }
        return opened;
      }),
    listVaults: (listed) => run(() => listVaults(context, listed)),
    acceptVault: (shown) => vaultOf(() => acceptVault(context, shown)),

    addMember: (vaultId, person, role) => vaultOf(() => addMember(context, vaultId, person, role)),
    setRole: (vaultId, person, role) => vaultOf(() => setRole(context, vaultId, person, role)),
    removeMembers: (vaultIds, people) =>
      run(async () => {
        const results: RemovalResult[] = [];
        for (const result of await removeMembers(context, vaultIds, people))
          results.push(
            result.error === undefined
              ? result
              : { ...result, error: namedError(result.error, keyring) },
          );
        return results;
      }),
    rotate: (vaultId) => vaultOf(() => rotateVault(context, vaultId, { isWanted: true })),
    leave: (vaultId) => run(() => leaveVault(context, vaultId)),
    transferOwnership: (vaultId, person, { recoveryKeyCode }) =>
      vaultOf(() =>
        recovered(recoveryKeyCode, (seed) => transferOwnership(context, vaultId, person, seed)),
      ),
    deleteVault: (vaultId) => run(() => deleteVault(context, vaultId)),
    history: (vaultId, asked) => run(() => readHistory(context, vaultId, asked)),
    unfinished: () => run(() => unfinishedWork(context)),
    settle: () =>
      run(async () => {
        return unfinishedWork(context, await finish());
      }),

    createNode: ({ vaultId, nodeId }, sections) =>
      run(() => createNodes(context, vaultId, [{ nodeId, sections }])),
    createNodes: (vaultId, nodes) => run(() => createNodes(context, vaultId, nodes)),
    readNode: (address) => run(() => readNode(context, address)),
    readSection: (address, name) => run(() => readSection(context, address, name)),
    writeSection: ({ vaultId, nodeId }, name, change) =>
      run(async () => {
        const [section] = await writeSections(context, vaultId, [{ ...change, nodeId, name }]);
        if (section === undefined) throw new RangeError('One change has one result');
        return section;
      }),
    writeSections: (vaultId, changes) => run(() => writeSections(context, vaultId, changes)),
    deleteNode: (address, shown) => run(() => deleteNode(context, address, shown)),
    readVault: (vaultId) => run(() => readVault(context, vaultId)),
    changes: (vaultId, afterChange) => run(() => readChanges(context, vaultId, afterChange)),

    forgetVault: (vaultId) =>
      run(async () => {
        await context.book.forget(vaultId);
        await context.unaccepted.change((records) => records.deleteAll(vaultRecords(vaultId)));
        context.checkpoints.forget(vaultId);
      }),
    fingerprintOf: (person) =>
      run(async () => {
        const id = keyring.idOf(person);
        await keyring.load([id], true);
        const newest = keyring.newest(id);
        if (newest !== undefined) return fingerprint(newest);
        throw new CloakApiError(404, { code: 'identity_required', userId: id });
      }),
    confirmFingerprint: (person, code) =>
      run(async () => ({ falseIn: await keyring.confirm(keyring.idOf(person), code) })),
    checkRecoveryKeyCode: (code) =>
      run(() => recovered(code, () => Promise.resolve(true)).catch(isAnotherCode)),
    deleteAccount: async ({ recoveryKeyCode, onProgress }) => {
      await run(() =>
        recovered(recoveryKeyCode, (seed) => deleteAccount(context, seed, onProgress)),
      );
      await close('closed');
    },

    close: () => close('closed'),
  };

  // What fails here is still in `unfinished()`, and an error that ends the session closes it.
  run(finish).catch(() => undefined);
  return session;
}

/** Tells a code that is not the user's from one that could not be read. */
function isAnotherCode(error: unknown): boolean {
  if (error instanceof CloakUnlockError) return false;
  throw error;
}
