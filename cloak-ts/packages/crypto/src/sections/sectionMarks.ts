import { equalBytes } from '../primitives/bytes.ts';
import type { SectionHeaderFields } from './sectionWrites.ts';

/** What a device remembers of a section: the newest write it saw (`PROTOCOL.md` §15). */
export interface SectionMark {
  /** Its `dataVersion`, the highest seen. */
  readonly dataVersion: number;
  /** Its `writeHash`. */
  readonly writeHash: Uint8Array;
  /** The head it cites. */
  readonly logSeq: number;
}

/** A write as a mark is compared with it. */
export type OrderedWrite = Pick<
  SectionHeaderFields,
  'dataVersion' | 'logSeq' | 'previousWriteHash'
> & {
  /** The write's `writeHash`, as computed from its header. */
  readonly writeHash: Uint8Array;
};

/**
 * Checks a write against what this device has seen of the section (`PROTOCOL.md` §8.4 rule 5). A
 * section of a node the device knows to be deleted is refused without asking.
 *
 * @param mark What the device has seen; absent when it has seen nothing.
 * @param write The write.
 * @returns `undefined` when the write may be shown, `rollback` when it is behind or dated before the
 *   one it follows, `fork` when it has the same version and another hash or does not chain to the one
 *   seen.
 */
export function checkSectionOrder(
  mark: SectionMark | undefined,
  write: OrderedWrite,
): 'rollback' | 'fork' | undefined {
  if (mark === undefined) return undefined;
  if (write.dataVersion < mark.dataVersion) return 'rollback';
  if (write.dataVersion === mark.dataVersion)
    return equalBytes(write.writeHash, mark.writeHash) ? undefined : 'fork';
  if (write.logSeq < mark.logSeq) return 'rollback';
  const isNext = write.dataVersion === mark.dataVersion + 1;
  const chains =
    write.previousWriteHash !== undefined && equalBytes(write.previousWriteHash, mark.writeHash);
  return isNext && !chains ? 'fork' : undefined;
}
