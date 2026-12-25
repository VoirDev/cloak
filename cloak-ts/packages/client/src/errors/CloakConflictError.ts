import type { NodeAddress } from '../nodes/NodeAddress.ts';
import type { DecryptedSection } from '../sections/DecryptedSection.ts';
import type { CloakErrorKind } from './CloakErrorKind.ts';

/** A section somebody changed after the user was shown it. */
export interface SectionConflict {
  /** The record. */
  readonly address: NodeAddress;
  /** Section name. */
  readonly name: string;
  /** The section as it is now; `null` when it was never written. */
  readonly current: DecryptedSection | null;
}

/**
 * Someone changed a section after the user was shown it. Nothing was written. Show the conflicts and
 * let the user decide; to save over one, write again with `basedOn` set to its `current`.
 */
export class CloakConflictError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** Each changed section as it is now. */
  readonly conflicts: readonly SectionConflict[];

  /** @param conflicts Each changed section as it is now. */
  constructor(conflicts: readonly SectionConflict[]) {
    super('Someone changed this meanwhile; nothing was written');
    this.name = 'CloakConflictError';
    this.conflicts = conflicts;
  }
}
