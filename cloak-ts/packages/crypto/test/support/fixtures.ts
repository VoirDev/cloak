import {
  followKeyChain,
  openCheckpoint,
  type CheckpointLeaf,
  type KeyStatement,
  type KeyTrust,
  type LogEntry,
  type OpenCheckpoints,
  type PublicKeys,
  type SectionHeader,
  type VaultLogState,
} from '../../src/index.ts';
import type { LogEntryKind, Role, VaultKind } from '../../src/index.ts';
import { CRYPTO_SUITE } from '../../src/identity/publicKeys.ts';
import { readVaultLog } from './readVaultLog.ts';
import {
  child,
  hex,
  num,
  named,
  objects,
  optionalHex,
  optionalNum,
  optionalText,
  text,
  vectors,
  type Json,
} from './vectors.ts';

/** A vector identity: one key version with its private keys. */
export interface VectorIdentity {
  /** Name such as `alice-v1`. */
  readonly name: string;
  /** Public keys. */
  readonly keys: PublicKeys;
  /** X25519 private key. */
  readonly encryptionPrivateKey: Uint8Array;
  /** Ed25519 seed. */
  readonly signingSeed: Uint8Array;
  /** Recovery key. */
  readonly recoveryKey: Uint8Array;
  /** Recovery signing seed. */
  readonly recoverySigningSeed: Uint8Array;
  /** Expected `keysDigest`. */
  readonly keysDigest: string;
}

/** Reads an identity as the vectors write it. */
export function toIdentity(json: Json): VectorIdentity {
  return {
    name: text(json, 'name'),
    keys: {
      userId: text(json, 'userId'),
      keyVersion: num(json, 'keyVersion'),
      cryptoSuite: CRYPTO_SUITE,
      encryptionPublicKey: hex(json, 'encryptionPublicKey'),
      signingPublicKey: hex(json, 'signingPublicKey'),
      recoverySigningPublicKey: hex(json, 'recoverySigningPublicKey'),
    },
    encryptionPrivateKey: hex(json, 'encryptionPrivateKey'),
    signingSeed: hex(json, 'signingSeed'),
    recoveryKey: hex(json, 'recoveryKey'),
    recoverySigningSeed: hex(json, 'recoverySigningSeed'),
    keysDigest: text(json, 'keysDigest'),
  };
}

const IDENTITY = vectors('identity.json');

/** Every identity of identity.json. */
export const IDENTITIES: readonly VectorIdentity[] = objects(IDENTITY, 'identities').map(
  toIdentity,
);

/** A vector identity by name, such as `alice-v1`. */
export function identityNamed(name: string): VectorIdentity {
  const found = IDENTITIES.find((identity) => identity.name === name);
  if (found === undefined) throw new Error(`No vector identity ${name}`);
  return found;
}

/** The vector identity of a user's key version. */
export function identityOf(userId: string, keyVersion: number): VectorIdentity {
  const found = IDENTITIES.find(
    ({ keys }) => keys.userId === userId && keys.keyVersion === keyVersion,
  );
  if (found === undefined) throw new Error(`No vector identity ${userId} v${String(keyVersion)}`);
  return found;
}

/** Reads a key statement; its keys are those of the identity it names. */
export function toStatement(json: Json): KeyStatement {
  return {
    keys: identityOf(text(json, 'userId'), num(json, 'keyVersion')).keys,
    signature: hex(json, 'signature'),
    recoverySignature: optionalHex(json, 'recoverySignature'),
  };
}

/** Every key statement of identity.json. */
export const STATEMENTS: readonly KeyStatement[] = objects(IDENTITY, 'statements').map(toStatement);

/** What a reader knows who verified every key statement of identity.json. */
export const TRUST: KeyTrust = {
  chainsOf(userId) {
    const first = IDENTITIES.find(({ keys }) => keys.userId === userId && keys.keyVersion === 1);
    if (first === undefined) return [];
    const chain = followKeyChain(first.keys, STATEMENTS);
    if (!chain.ok) throw new Error(chain.reason);
    return [chain.versions];
  },
};

/** Reads a checkpoint leaf. */
export function toLeaf(json: Json): CheckpointLeaf {
  return {
    nodeId: text(json, 'nodeId'),
    sectionName: text(json, 'sectionName'),
    dataVersion: num(json, 'dataVersion'),
    writeHash: hex(json, 'writeHash'),
  };
}

/** Reads a log entry. */
export function toLogEntry(json: Json): LogEntry {
  const entry = child(json, 'entry');
  return {
    vaultId: text(entry, 'vaultId'),
    seq: num(entry, 'seq'),
    previousHash: hex(json, 'previousHash'),
    kind: text(entry, 'kind') as LogEntryKind,
    vaultKind: optionalText(entry, 'vaultKind') as VaultKind | undefined,
    subjectUserId: optionalText(entry, 'subjectUserId'),
    role: optionalText(entry, 'role') as Role | undefined,
    keyVersion: num(entry, 'keyVersion'),
    subjectKeys: optionalHex(entry, 'subjectKeys'),
    subjectKeyVersion: optionalNum(entry, 'subjectKeyVersion'),
    keyCommitment: optionalHex(entry, 'keyCommitment'),
    checkpoint: optionalHex(entry, 'checkpoint'),
    authorUserId: text(entry, 'authorUserId'),
    authorKeyVersion: num(entry, 'authorKeyVersion'),
    signature: optionalHex(json, 'signature') ?? new Uint8Array(0),
    confirmation: optionalHex(json, 'confirmation'),
    entryHash: optionalHex(json, 'entryHash'),
    checkpointLeaves:
      json['checkpointLeaves'] === undefined
        ? undefined
        : objects(json, 'checkpointLeaves').map(toLeaf),
  };
}

/** An accepted log of vault-log.json. */
export interface VectorLog {
  /** The vault. */
  readonly vaultId: string;
  /** Its entries. */
  readonly entries: readonly LogEntry[];
  /** The log as the file writes it. */
  readonly json: Json;
}

const LOGS = objects(vectors('vault-log.json'), 'logs');

/** An accepted log by name. */
export function logNamed(name: string): VectorLog {
  const json = named(LOGS, name);
  return {
    vaultId: text(json, 'vaultId'),
    entries: objects(json, 'entries').map(toLogEntry),
    json,
  };
}

/**
 * The state of an accepted log, or of its first entries.
 *
 * @param log The log.
 * @param seq How many entries to read; all by default.
 * @returns The verified state.
 */
export function stateOf({ vaultId, entries }: VectorLog, seq = entries.length): VaultLogState {
  const result = readVaultLog({ vaultId, entries: entries.slice(0, seq), trust: TRUST });
  if (!result.ok) throw new Error(`${result.reason} at ${String(result.failSeq)}`);
  return result.state;
}

/** The checkpoints of an accepted log, opened from the leaves the vectors give. */
export function checkpointsOf({ entries }: VectorLog): OpenCheckpoints {
  return new Map(
    entries.flatMap(({ seq, checkpoint, checkpointLeaves }) => {
      if (checkpoint === undefined || checkpointLeaves === undefined) return [];
      const contents = openCheckpoint(checkpointLeaves, checkpoint);
      if (contents === undefined) throw new Error(`Checkpoint ${String(seq)} does not open`);
      return [[seq, contents] as const];
    }),
  );
}

const WRITES = objects(vectors('sections.json'), 'writes');

/** A write of sections.json. */
export interface VectorWrite {
  /** Its header with the signature. */
  readonly header: SectionHeader;
  /** Its ciphertext; absent for a deletion. */
  readonly ciphertext: Uint8Array | undefined;
  /** The write as the file writes it. */
  readonly json: Json;
}

/** A write by name. */
export function writeNamed(name: string): VectorWrite {
  const json = named(WRITES, name);
  const header = child(json, 'header');
  const deleted = num(header, 'deleted');
  return {
    header: {
      vaultId: text(header, 'vaultId'),
      nodeId: text(header, 'nodeId'),
      sectionName: text(header, 'sectionName'),
      vaultKeyVersion: num(header, 'vaultKeyVersion'),
      dataVersion: num(header, 'dataVersion'),
      deleted: deleted > 1 ? (deleted as unknown as boolean) : deleted === 1,
      logSeq: num(header, 'logSeq'),
      logHeadHash: hex(header, 'logHeadHash'),
      previousWriteHash: optionalHex(header, 'previousWriteHash'),
      writerUserId: text(header, 'writerUserId'),
      writerKeyVersion: num(header, 'writerKeyVersion'),
      ciphertextHash: optionalHex(header, 'ciphertextHash'),
      signature: optionalHex(json, 'signature') ?? new Uint8Array(0),
    },
    ciphertext: optionalHex(json, 'ciphertext'),
    json,
  };
}

/** The code a call throws, if it throws a Cloak error. */
export function errorCode(call: () => unknown): string | undefined {
  try {
    call();
  } catch (error: unknown) {
    if (error instanceof Error && 'code' in error) return String(error.code);
    throw error;
  }
  return undefined;
}
