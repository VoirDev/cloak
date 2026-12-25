import {
  compareSections,
  createVaultLogReader,
  encryptSection,
  entryHash,
  headerWriteHash,
  logHead,
  sectionsDigest,
  sign,
  signLogEntry,
  signNodeDeletion,
  signSectionWrite,
  toBase64Url,
  toSectionHeader,
  vaultAcceptanceMessage,
  type CheckpointLeaf,
  type KeyTrust,
  type LogEntry,
  type LogEntryFields,
  type SectionHeaderFields,
  type SectionWriteFields,
  type VaultLogState,
} from '@voirdev/cloak-crypto';

import type { Self } from '../account/Self.ts';
import type { Schemas } from '../api/transport.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';

/** What an entry says beyond its place in the log and its author. */
export type EntryContent = Omit<
  LogEntryFields,
  'vaultId' | 'seq' | 'previousHash' | 'authorUserId' | 'authorKeyVersion'
>;

/** One section write to sign (`PROTOCOL.md` §8.2). */
export interface NewWrite {
  /** The node. */
  readonly nodeId: string;
  /** Whether the request creates the node. */
  readonly createsNode: boolean;
  /** Section name. */
  readonly sectionName: string;
  /** The content as bytes; absent for a deletion. */
  readonly content?: Uint8Array | undefined;
  /** The section's latest write, which this one chains to; absent for the first. */
  readonly latest?: SectionHeaderFields | undefined;
}

/** A live section as the user was shown it. */
export type SeenSection = Omit<CheckpointLeaf, 'nodeId'>;

/** A signed deletion of a node. */
export interface SignedDeletion {
  /** The node. */
  readonly nodeId: string;
  /** The signature. */
  readonly signature: Uint8Array;
}

/**
 * One request that changes one vault (`PROTOCOL.md` §12.0). Every entry is signed on top of the state
 * the ones before it leave and then judged by the very rules readers use, so nothing is sent that
 * others would refuse.
 */
export class ChangeRequest {
  /** The vault. */
  readonly vaultId: string;
  readonly #self: Self;
  readonly #trust: KeyTrust;
  readonly #changes: Schemas['Change'][] = [];
  readonly #entries: Uint8Array[] = [];
  readonly #writes: SectionHeaderFields[] = [];
  readonly #deletions: SignedDeletion[] = [];
  #state: VaultLogState | undefined;
  #acceptance: Schemas['AcceptanceSignature'] | undefined;

  /**
   * @param self The user, who signs.
   * @param trust The keys entries are judged by.
   * @param vaultId The vault.
   * @param before Its verified log; absent for a new vault.
   */
  constructor(self: Self, trust: KeyTrust, vaultId: string, before?: VaultLogState) {
    this.#self = self;
    this.#trust = trust;
    this.vaultId = vaultId;
    this.#state = before;
  }

  /** The changes, in the order to apply them. */
  get changes(): readonly Schemas['Change'][] {
    return this.#changes;
  }

  /** The vault's log as the changes so far leave it. */
  get state(): VaultLogState {
    if (this.#state === undefined) throw new RangeError('A new vault starts with its first entry');
    return this.#state;
  }

  /** `entryHash` of each entry signed here, in order. */
  get entries(): readonly Uint8Array[] {
    return this.#entries;
  }

  /** The acceptance signed here, if any. */
  get acceptance(): Schemas['AcceptanceSignature'] | undefined {
    return this.#acceptance;
  }

  /** The section writes signed here, in order. */
  get writes(): readonly SectionHeaderFields[] {
    return this.#writes;
  }

  /** The node deletions signed here. */
  get deletions(): readonly SignedDeletion[] {
    return this.#deletions;
  }

  /**
   * Adds a change to the request.
   *
   * @param change The change; its log entry comes from {@link ChangeRequest.sign}.
   */
  add(change: Schemas['Change']): void {
    this.#changes.push(change);
  }

  /**
   * Signs an entry that needs nothing beside it, and adds it.
   *
   * @param content What it says.
   * @param confirmationSeed As for {@link ChangeRequest.sign}.
   */
  append(content: EntryContent, confirmationSeed?: Uint8Array): void {
    this.add({ type: 'append_entry', log: this.sign(content, confirmationSeed) });
  }

  /**
   * Signs a log entry (`PROTOCOL.md` §7.3).
   *
   * @param content What it says.
   * @param confirmationSeed The recovery signing key, for a kind that needs it (§7.1).
   * @returns The entry as the API takes it.
   * @throws {CloakApiError} as the server would refuse it: `role_required` when the user has no right
   *   to it, `log_rejected` for any other rule.
   */
  sign(content: EntryContent, confirmationSeed?: Uint8Array): Schemas['LogEntryInput'] {
    const { userId, keyVersion, secrets } = this.#self;
    const { vaultId } = this;
    const from = this.#state;
    const head = from && logHead(from);
    const fields: LogEntryFields = {
      ...content,
      vaultId,
      seq: (head?.seq ?? 0) + 1,
      previousHash: head?.hash,
      authorUserId: userId,
      authorKeyVersion: keyVersion,
    };
    const hash = entryHash(fields);
    const entry: LogEntry = {
      ...fields,
      entryHash: hash,
      signature: signLogEntry(fields, secrets.signingSeed),
      ...(confirmationSeed && { confirmation: signLogEntry(fields, confirmationSeed) }),
    };
    const reader = createVaultLogReader({ vaultId, trust: this.#trust, from });
    const judged = reader.read([entry]) ?? reader.finish();
    if (!judged.ok) {
      const { reason } = judged;
      const detail = `The log would refuse this entry: ${reason}`;
      if (reason === 'not_authorized')
        throw new CloakApiError(403, { code: 'role_required', detail, vaultId });
      throw new CloakApiError(400, { code: 'log_rejected', reason, detail, vaultId });
    }
    this.#state = judged.state;
    this.#entries.push(hash);
    return entryBody(entry);
  }

  /**
   * Signs the user's acceptance of the vault at its head (`PROTOCOL.md` §9).
   *
   * @returns The acceptance as the API takes it.
   */
  accept(): Schemas['AcceptanceSignature'] {
    const { userId, keyVersion, secrets } = this.#self;
    const { seq: logSeq, hash: logHeadHash } = logHead(this.state);
    const { vaultId } = this;
    const message = vaultAcceptanceMessage({ userId, keyVersion, vaultId, logSeq, logHeadHash });
    const signature = toBase64Url(sign(secrets.signingSeed, message));
    this.#acceptance = { logSeq, keyVersion, signature };
    return this.#acceptance;
  }

  /**
   * Encrypts, signs and adds one section write, on the head the changes so far leave.
   *
   * @param vaultKey The vault's current key.
   * @param write The write.
   */
  write(vaultKey: Uint8Array, write: NewWrite): void {
    const { userId, keyVersion, secrets } = this.#self;
    const { nodeId, createsNode, sectionName, content, latest } = write;
    const head = logHead(this.state);
    const address = {
      vaultId: this.vaultId,
      nodeId,
      sectionName,
      vaultKeyVersion: head.keyVersion,
    };
    const ciphertext = content && encryptSection(vaultKey, address, content);
    const fields: SectionWriteFields = {
      ...address,
      dataVersion: (latest?.dataVersion ?? 0) + 1,
      deleted: ciphertext === undefined,
      logSeq: head.seq,
      logHeadHash: head.hash,
      ...(latest && { previousWriteHash: headerWriteHash(latest) }),
      writerUserId: userId,
      writerKeyVersion: keyVersion,
      ...(ciphertext && { ciphertext }),
    };
    this.add({
      type: 'write_section',
      nodeId,
      createsNode,
      sectionName,
      vaultKeyVersion: head.keyVersion,
      dataVersion: fields.dataVersion,
      deleted: fields.deleted,
      logSeq: head.seq,
      logHeadHash: toBase64Url(head.hash),
      ...(fields.previousWriteHash && {
        previousWriteHash: toBase64Url(fields.previousWriteHash),
      }),
      writerKeyVersion: keyVersion,
      ...(ciphertext && { ciphertext: toBase64Url(ciphertext) }),
      signature: toBase64Url(signSectionWrite(fields, secrets.signingSeed)),
    });
    this.#writes.push(toSectionHeader(fields));
  }

  /**
   * Signs and adds the end of a node (`PROTOCOL.md` §8.5).
   *
   * @param nodeId The node.
   * @param sections Every live section, as the user was shown it.
   */
  deleteNode(nodeId: string, sections: readonly SeenSection[]): void {
    const { userId, keyVersion, secrets } = this.#self;
    const head = logHead(this.state);
    const signature = signNodeDeletion(
      {
        vaultId: this.vaultId,
        nodeId,
        logSeq: head.seq,
        logHeadHash: head.hash,
        sectionsDigest: sectionsDigest(sections),
        writerUserId: userId,
        writerKeyVersion: keyVersion,
      },
      secrets.signingSeed,
    );
    const inOrder = sections.toSorted((one, other) =>
      compareSections({ ...one, nodeId }, { ...other, nodeId }),
    );
    this.add({
      type: 'delete_node',
      nodeId,
      sections: inOrder.map(({ sectionName, dataVersion, writeHash }) => ({
        sectionName,
        dataVersion,
        writeHash: toBase64Url(writeHash),
      })),
      logSeq: head.seq,
      logHeadHash: toBase64Url(head.hash),
      writerKeyVersion: keyVersion,
      signature: toBase64Url(signature),
    });
    this.#deletions.push({ nodeId, signature });
  }
}

/**
 * A signed entry as the API takes it.
 *
 * @param entry The entry.
 * @returns Its JSON, absent fields left out.
 */
export function entryBody(entry: LogEntry): Schemas['LogEntryInput'] {
  const bytes = (value: Uint8Array | undefined): string | undefined => value && toBase64Url(value);
  const optional = {
    vaultKind: entry.vaultKind,
    subjectUserId: entry.subjectUserId,
    role: entry.role,
    subjectKeys: bytes(entry.subjectKeys),
    subjectKeyVersion: entry.subjectKeyVersion,
    keyCommitment: bytes(entry.keyCommitment),
    checkpoint: bytes(entry.checkpoint),
    confirmationSignature: bytes(entry.confirmation),
  };
  return {
    seq: entry.seq,
    kind: entry.kind,
    keyVersion: entry.keyVersion,
    authorKeyVersion: entry.authorKeyVersion,
    signature: toBase64Url(entry.signature),
    ...withoutAbsent(optional),
  };
}

/** Leaves out properties that are `undefined`: the API omits what has no value. */
function withoutAbsent<T extends object>(
  value: T,
): { [Key in keyof T]?: Exclude<T[Key], undefined> } {
  return Object.fromEntries(
    Object.entries(value).filter(([, property]) => property !== undefined),
  ) as { [Key in keyof T]?: Exclude<T[Key], undefined> };
}
