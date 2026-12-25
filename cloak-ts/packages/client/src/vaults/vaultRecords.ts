import type { LogPoint, MembershipChange, VaultLogState } from '@voirdev/cloak-crypto';
import * as z from 'zod';

import type { RecordType } from '../storage/LocalState.ts';
import { storedBytes, storedCount, storedMap } from '../storage/recordShapes.ts';

/** The last entry of a vault's log this device verified. */
export interface VerifiedHead {
  /** Its `seq`. */
  readonly seq: number;
  /** Its `entryHash`. */
  readonly hash: Uint8Array;
}

/** Whether this device lets a vault vouch for its members (`PROTOCOL.md` §9). */
export interface Vouching {
  /** Whether it vouched for its members when this device last read it. */
  readonly vouches: boolean;
  /**
   * Whether it committed keys the user found false. It vouches for nobody then until the user, shown
   * its members after the removal, accepts it on this device again.
   */
  readonly heldFalseKeys: boolean;
}

/** A role as stored. */
const role = z.enum(['viewer', 'editor', 'admin', 'owner']);

/** A kind of entry as stored. */
const entryKind = z.enum([
  'vault_created',
  'member_added',
  'member_role_set',
  'member_removed',
  'member_keys_replaced',
  'key_rotated',
  'ownership_transferred',
  'vault_deleted',
]);

/** An entry of a log, stored without its `seq`, which is its place in the list. */
const point = z.tuple([storedBytes, entryKind, storedCount, z.string(), storedCount]);

/** Every entry of a log. */
const points = z.codec(
  z.array(point),
  z.custom<readonly LogPoint[]>((value) => Array.isArray(value)),
  {
    decode: (stored) =>
      stored.map(([hash, kind, keyVersion, authorUserId, authorKeyVersion], index) => ({
        seq: index + 1,
        hash,
        kind,
        keyVersion,
        authorUserId,
        authorKeyVersion,
      })),
    encode: (list) =>
      list.map((entry): z.output<typeof point> => [
        entry.hash,
        entry.kind,
        entry.keyVersion,
        entry.authorUserId,
        entry.authorKeyVersion,
      ]),
  },
);

/** A membership. */
const membership = z.object({
  role,
  keyVersion: storedCount,
  keysDigest: storedBytes,
});

/** Every change of one user's membership. */
const membershipChanges: z.ZodType<readonly MembershipChange[]> = z.array(
  z.object({ seq: storedCount, membership: membership.optional() }),
);

/** A verified log, field by field. */
const snapshot: z.ZodType<VaultLogState> = z.object({
  vaultId: z.string(),
  kind: z.enum(['personal', 'shared']),
  points,
  members: storedMap(z.tuple([z.string(), membership])),
  history: storedMap(z.tuple([z.string(), membershipChanges])),
  checkpoints: z.array(z.object({ seq: storedCount, root: storedBytes })),
  commitments: storedMap(z.tuple([storedCount, storedBytes])),
  rotationDue: z.boolean(),
  deleted: z.boolean(),
});

/** Name prefix of every record of a vault the user accepted. */
export const VAULTS = 'vaults/';

/** Name prefix of what the device drops when the user's access to a vault ended. */
export function vaultRecords(vaultId: string): string {
  return `${VAULTS}${vaultId}/`;
}

/** The newest verified head of a vault, kept also once the vault is forgotten. */
export function headRecord(vaultId: string): RecordType<VerifiedHead> {
  return { name: `heads/${vaultId}`, shape: z.object({ seq: storedCount, hash: storedBytes }) };
}

/** The verified log of a vault the user accepted. */
export function snapshotRecord(vaultId: string): RecordType<VaultLogState> {
  return { name: `${vaultRecords(vaultId)}log`, shape: snapshot };
}

/** Whether a vault vouches on this device. */
export function vouchingRecord(vaultId: string): RecordType<Vouching> {
  return {
    name: `${vaultRecords(vaultId)}vouching`,
    shape: z.object({
      vouches: z.boolean(),
      heldFalseKeys: z.boolean(),
    }),
  };
}
