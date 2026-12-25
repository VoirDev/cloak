import type { LogRefusal } from '@voirdev/cloak-crypto';

import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * Why a vault log, or what the server says about it, was refused: one of the log rules of
 * `PROTOCOL.md` §7.6 as {@link LogRefusal} names them, or
 *
 * `state_mismatch`: what the server says about the vault disagrees with its verified log.
 */
export type CloakVaultLogErrorReason = LogRefusal | 'state_mismatch';

/**
 * A vault log failed verification, or the server's answer disagrees with it. The server is
 * faulty or lying; nothing it returned about the vault is used.
 */
export class CloakVaultLogError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'attack_possible';
  /** Vault whose log was refused. */
  readonly vaultId: string;
  /** What was wrong. */
  readonly reason: CloakVaultLogErrorReason;
  /** The refused entry's `seq`, when the failure is about one entry. */
  readonly seq: number | undefined;

  /**
   * @param vaultId Vault whose log was refused.
   * @param reason What was wrong.
   * @param seq The refused entry's `seq`, if any.
   * @param options The error behind it, if any.
   */
  constructor(
    vaultId: string,
    reason: CloakVaultLogErrorReason,
    seq?: number,
    options?: ErrorOptions,
  ) {
    super(
      `The vault log was refused: ${reason}${seq === undefined ? '' : ` at entry ${String(seq)}`}`,
      options,
    );
    this.name = 'CloakVaultLogError';
    this.vaultId = vaultId;
    this.reason = reason;
    this.seq = seq;
  }
}
