import type { ContentRefusal, StandingRefusal } from '@voirdev/cloak-crypto';

import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * Why a section's latest write is refused: a rule of `PROTOCOL.md` §8.4, as {@link StandingRefusal}
 * and {@link ContentRefusal} name it, or `node_deleted`: this device knows the node to be deleted.
 * `rollback` and `fork` also come from what this device saw (§15).
 */
export type SectionRefusal = StandingRefusal | ContentRefusal | 'node_deleted';

/** Refusals of a served section that ordinary events explain; any other may be an attack. */
const REFUSED_KINDS: Readonly<Partial<Record<SectionRefusal, CloakErrorKind>>> = {
  key_unavailable: 'wait',
  not_in_checkpoint: 'user',
  bad_content: 'user',
};

/**
 * What an application does with a refused section.
 *
 * @param reason Why it was refused.
 * @returns The kind.
 */
export function refusedSectionKind(reason: SectionRefusal): CloakErrorKind {
  return REFUSED_KINDS[reason] ?? 'attack_possible';
}

/**
 * Why a change of a record was refused:
 *
 * - `refused_basis`: it is based on a section nobody here could read;
 * - `missing_basis`: it is based on a section the server no longer serves;
 * - `last_section`: it would delete the record's last section: delete the record;
 * - `not_an_editor`: the user's role does not let them write;
 * - `rollback`, `fork`: the server turned the record back, or shows two histories of it.
 */
export type CloakSectionErrorReason =
  'refused_basis' | 'missing_basis' | 'last_section' | 'not_an_editor' | 'rollback' | 'fork';

/** A change of a record was refused on this device. Nothing was written. */
export class CloakSectionError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind;
  /** Vault the change was for. */
  readonly vaultId: string;
  /** Node the change was for; absent when it was for none in particular. */
  readonly nodeId: string | undefined;
  /** Names of the sections it was refused for; empty when for all of the node. */
  readonly names: readonly string[];
  /** Why it was refused. */
  readonly reason: CloakSectionErrorReason;

  /**
   * @param reason Why the change was refused.
   * @param vaultId Vault it was for.
   * @param nodeId Node it was for.
   * @param names Names of the sections it was refused for.
   */
  constructor(
    reason: CloakSectionErrorReason,
    vaultId: string,
    nodeId?: string,
    names: readonly string[] = [],
  ) {
    super(`The change was refused: ${reason}`);
    this.name = 'CloakSectionError';
    this.kind = reason === 'rollback' || reason === 'fork' ? 'attack_possible' : 'user';
    this.vaultId = vaultId;
    this.nodeId = nodeId;
    this.names = names;
    this.reason = reason;
  }
}
