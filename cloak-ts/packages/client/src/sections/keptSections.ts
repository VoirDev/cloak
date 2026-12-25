import * as z from 'zod';

import { sectionWrite, type ServedWrite } from '../api/shapes.ts';
import type { RecordType } from '../storage/LocalState.ts';
import { storedCount, storedMap } from '../storage/recordShapes.ts';
import { vaultRecords } from '../vaults/vaultRecords.ts';

/** A section's latest write as this device read it. */
export interface KeptWrite {
  /** The write, its ciphertext too. */
  readonly write: ServedWrite;
  /** The end of the log it was last judged to stand by; absent for one that was refused. */
  readonly stoodAt?: number | undefined;
}

/** Part of a vault's live sections (`PROTOCOL.md` §15). */
export interface KeptSections {
  /** The change number up to which the part is complete. */
  readonly through: number;
  /** Latest writes by {@link placeKey}. */
  readonly writes: ReadonlyMap<string, KeptWrite>;
}

/** The buckets of a vault: the first character of a node's id. */
export const BUCKETS: readonly string[] = Array.from('0123456789abcdef');

/** The live sections whose node ids start with a character. */
export function keptSectionsRecord(vaultId: string, bucket: string): RecordType<KeptSections> {
  return {
    name: `${vaultRecords(vaultId)}sections/${bucket}`,
    shape: z.object({
      through: z.number().int().nonnegative(),
      writes: storedMap(
        z.tuple([z.string(), z.object({ write: sectionWrite, stoodAt: storedCount.optional() })]),
      ),
    }),
  };
}
