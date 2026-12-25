import { fromBase64Url, isSectionName, toBase64Url } from '@voirdev/cloak-crypto';
import * as z from 'zod';

import type { Schemas } from './transport.ts';

/**
 * The runtime shape of everything the server sends. Every key, digest, signature and blob has its
 * exact size and becomes bytes; ids have one spelling, and numbers stay within their types, so a
 * comparison further on never meets a second form of the same value. A shape says nothing about
 * whether a value is true: that is verified where it is used.
 */

/** Ties a shape to the schema of the contract it reads, so the two cannot drift apart. */
function of<Name extends keyof Schemas>() {
  return <Shape extends z.ZodType<unknown, Schemas[Name]>>(shape: Shape): Shape => shape;
}

/** Base64url without padding of a value whose length in bytes passes [fits], as bytes. */
function blob(fits: (bytes: number) => boolean) {
  const text = z
    .string()
    .regex(/^[A-Za-z0-9_-]*$/)
    .refine(({ length }) => length % 4 !== 1 && fits(Math.floor((length * 3) / 4)));
  return z.codec(
    text,
    z.custom<Uint8Array>((value) => value instanceof Uint8Array),
    {
      decode: (value) => fromBase64Url(value),
      encode: (value) => toBase64Url(value),
    },
  );
}

/** A value of one exact length. */
function sized(length: number) {
  return blob((bytes) => bytes === length);
}

/** A lowercase canonical UUID. */
export const uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);

/** A 32-byte key or digest. */
const key32 = sized(32);

/** A signature blob: `0x01` and an Ed25519 signature (`PROTOCOL.md` §4). */
const signature = sized(65);

/** A vault key sealed to a member (`PROTOCOL.md` §4, §6.3). */
const envelope = sized(81);

/** A private or recovery key bundle: an encrypted blob of three keys and any earlier ones. */
const bundle = blob((bytes) => bytes >= 41 + 97 && (bytes - (41 + 97)) % 32 === 0);

/** Section ciphertext: an encrypted blob of whole 256-byte blocks, at most 1 MiB. */
const ciphertext = blob((bytes) => bytes > 41 && (bytes - 41) % 256 === 0 && bytes <= 1_048_576);

/** A number of a vault's log, change feed or data versions, or a time in seconds. */
const position = z.number().int().min(1).max(Number.MAX_SAFE_INTEGER);

/** A change number, 0 before the first change. */
const changeNumber = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

/** A key version, or another count the API keeps in 32 bits. */
const count = z.number().int().min(1).max(2_147_483_647);

/** A role. */
const role = z.enum(['viewer', 'editor', 'admin', 'owner']);

/** An instant in ISO 8601, as the server states it. */
const instant = z.iso.datetime({ offset: true });

/** A section name. */
const sectionName = z.string().refine(isSectionName);

/** A cursor of the next page. */
const nextCursor = z.string().min(1).max(512).exactOptional();

/** A host user id: 1 to 255 bytes of UTF-8 (`PROTOCOL.md` §5.0). */
const hostUserId = z
  .string()
  .min(1)
  .max(255)
  .refine((value) => new TextEncoder().encode(value).length <= 255);

/** One key version. */
const publicKeys = of<'PublicKeys'>()(
  z.object({
    userId: uuid,
    keyVersion: count,
    cryptoSuite: z.literal(1),
    encryptionPublicKey: key32,
    signingPublicKey: key32,
    recoverySigningPublicKey: key32,
  }),
);

/** A key statement. */
const keyStatement = of<'KeyStatement'>()(
  z.object({
    keys: publicKeys,
    previousKeysDigest: key32.exactOptional(),
    signature,
    recoverySignature: signature.exactOptional(),
    createdAt: instant.exactOptional(),
  }),
);

/** People's key statements. */
export const userKeysBatch = of<'BatchGetUserKeysResponse'>()(
  z.object({
    items: z
      .array(
        z.object({
          userId: uuid,
          hostUserId: hostUserId.exactOptional(),
          deleted: z.boolean(),
          versions: z.array(keyStatement).max(100),
        }),
      )
      .max(100),
    missingUserIds: z.array(uuid).max(100),
  }),
);

/** One person's key statements, as a batch lists them. */
export type UserKeys = z.output<typeof userKeysBatch>['items'][number];

/**
 * The signed-in user's identity. KDF costs are only typed here: their bounds are the protocol's,
 * which the client checks before deriving anything (`invalid_kdf`).
 */
export const identity = of<'Identity'>()(
  z.object({
    hostUserId,
    keys: publicKeys,
    kdf: z.object({
      algorithm: z.literal('argon2id'),
      salt: sized(16),
      memoryKib: count,
      iterations: count,
      parallelism: z.literal(1),
    }),
    privateKeyBundle: bundle,
    recoveryKeyBundle: bundle,
    credentialsVersion: count,
    createdAt: instant,
    updatedAt: instant,
  }),
);

/** The signed-in user's identity. */
export type Identity = z.output<typeof identity>;

/** The server's clock and the limits of `GET /meta` the client works by. */
export const meta = z.object({
  now: instant,
  limits: z.object({
    maxRequestBytes: count,
    maxPageSize: count,
    maxIndexPageSize: count,
    maxPageBytes: count,
    maxSectionsPerNode: count,
    maxSectionsPerVault: count,
    maxStoredEntriesPerVault: count,
    maxChangesPerRequest: count,
  }),
});

/** The limits of `GET /meta` the client works by. */
export type Limits = z.output<typeof meta>['limits'];

/** A stored log entry. */
const logEntry = of<'LogEntry'>()(
  z.object({
    seq: position,
    kind: z.enum([
      'vault_created',
      'member_added',
      'member_role_set',
      'member_removed',
      'member_keys_replaced',
      'key_rotated',
      'ownership_transferred',
      'vault_deleted',
    ]),
    vaultKind: z.enum(['personal', 'shared']).exactOptional(),
    subjectUserId: uuid.exactOptional(),
    role: role.exactOptional(),
    keyVersion: count,
    subjectKeys: key32.exactOptional(),
    subjectKeyVersion: count.exactOptional(),
    keyCommitment: key32.exactOptional(),
    checkpoint: key32.exactOptional(),
    authorKeyVersion: count,
    signature,
    confirmationSignature: signature.exactOptional(),
    authorUserId: uuid,
    entryHash: key32,
    createdAt: instant,
  }),
);

/** A stored log entry, as the server states it. */
export type ServedEntry = z.output<typeof logEntry>;

/** A page of a vault's log. */
export const logPage = of<'VaultLogPage'>()(
  z.object({ items: z.array(logEntry).max(100), headSeq: position }),
);

/** A page of a vault's log. */
export type LogPage = z.output<typeof logPage>;

/** A vault as the server describes it. */
export const vault = of<'Vault'>()(
  z.object({
    id: uuid,
    kind: z.enum(['personal', 'shared']),
    accepted: z.boolean(),
    acceptance: z
      .object({ logSeq: position, keyVersion: count, signature, acceptedAt: instant })
      .exactOptional(),
    addedByUserId: uuid.exactOptional(),
    unacceptedUserIds: z.array(uuid).max(1000),
    deleted: z.boolean(),
    role,
    keyVersion: count,
    keyEnvelope: envelope.exactOptional(),
    envelopeUserKeyVersion: count.exactOptional(),
    logSeq: position,
    logHeadHash: key32,
    createdByUserId: uuid,
    createdAt: instant,
  }),
);

/** A vault as the server describes it: claims, until they match the verified log. */
export type VaultView = z.output<typeof vault>;

/** Several vaults with their next log entries. */
export const vaultBatch = of<'BatchGetVaultsResponse'>()(
  z.object({
    items: z
      .array(
        z.object({
          vaultId: uuid,
          found: z.boolean(),
          vault: vault.exactOptional(),
          log: logPage.exactOptional(),
        }),
      )
      .max(100),
  }),
);

/** A page of the user's vaults. */
export const vaultPage = of<'VaultPage'>()(
  z.object({ items: z.array(vault).max(100), nextCursor }),
);

/** A page of a vault's key versions. */
export const vaultKeys = of<'VaultKeyList'>()(
  z.object({
    items: z
      .array(
        z.object({
          version: count,
          previousVersion: z.number().int().min(0).max(2_147_483_647),
          previousWrappedKey: sized(73).exactOptional(),
          envelopes: z.array(z.object({ userKeyVersion: count, keyEnvelope: envelope })).max(100),
          createdAt: instant,
        }),
      )
      .max(100),
  }),
);

/** One version of a vault's key: the earlier one it leads to, and how the user received it. */
export type ServedVaultKey = z.output<typeof vaultKeys>['items'][number];

/** Where a vault stands after a change. */
export const changedVault = of<'ChangedVault'>()(
  z.object({ vaultId: uuid, logSeq: position, logHeadHash: key32, lastChangeSeq: changeNumber }),
);

/** A stored write without its ciphertext. */
const sectionHeader = of<'SectionHeader'>()(
  z.object({
    vaultId: uuid,
    nodeId: uuid,
    sectionName,
    vaultKeyVersion: count,
    dataVersion: position,
    deleted: z.boolean(),
    logSeq: position,
    logHeadHash: key32,
    previousWriteHash: key32.exactOptional(),
    writerUserId: uuid,
    writerKeyVersion: count,
    ciphertextHash: key32.exactOptional(),
    signature,
    writeHash: key32,
    changeSeq: position,
    writtenAt: instant,
  }),
);

/** A stored write without its ciphertext, as the server states it. */
export type ServedHeader = z.output<typeof sectionHeader>;

/** A stored write. */
export const sectionWrite = of<'SectionWrite'>()(
  sectionHeader.extend({ ciphertext: ciphertext.exactOptional() }),
);

/** A stored write, as the server states it. */
export type ServedWrite = z.output<typeof sectionWrite>;

/** The end of a node: a member's signed deletion, or a removal by the host. */
const nodeEnd = of<'NodeEnd'>()(
  z.object({
    nodeId: uuid,
    changeSeq: position,
    deletion: z
      .object({
        logSeq: position,
        logHeadHash: key32,
        sectionsDigest: key32,
        writerUserId: uuid,
        writerKeyVersion: count,
        signature,
      })
      .exactOptional(),
    endedAt: instant,
  }),
);

/** The end of a node, as the server states it. */
export type ServedEnd = z.output<typeof nodeEnd>;

/** The range of changes a page of a feed covers. */
const feedRange = { throughChangeSeq: changeNumber, lastChangeSeq: changeNumber };

/** A page of a vault's change feed without ciphertext. */
export const headerPage = of<'SectionHeaderPage'>()(
  z.object({
    items: z.array(sectionHeader).max(1000),
    ended: z.array(nodeEnd).max(1000),
    ...feedRange,
  }),
);

/** A page of a vault's change feed. */
export const sectionPage = of<'SectionPage'>()(
  z.object({
    items: z.array(sectionWrite).max(100),
    ended: z.array(nodeEnd).max(100),
    ...feedRange,
  }),
);

/** The latest writes of sections asked by address, without ciphertext. */
export const headerBatch = of<'BatchGetSectionHeadersResponse'>()(
  z.object({
    items: z.array(sectionHeader).max(100),
    missing: z.array(z.object({ nodeId: uuid, sectionName })).max(100),
    ended: z.array(nodeEnd).max(100),
  }),
);

/** A page of one node: its sections, deleted ones too, or its end. */
export const nodePage = of<'NodeSections'>()(
  z.object({
    vaultId: uuid,
    nodeId: uuid,
    sections: z.array(sectionWrite).max(100),
    end: nodeEnd.exactOptional(),
    nextCursor,
  }),
);

/** A leaf of a checkpoint. */
const checkpointLeaf = of<'CheckpointLeaf'>()(
  z.object({ nodeId: uuid, sectionName, dataVersion: position, writeHash: key32 }),
);

/** A page of a checkpoint's leaves. */
export const leafPage = of<'CheckpointLeafPage'>()(
  z.object({
    checkpointSeq: position,
    size: changeNumber,
    leaves: z.array(checkpointLeaf).max(1000),
    nextCursor,
  }),
);
