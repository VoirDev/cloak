import { Canonical } from '../primitives/canonical.ts';
import { LABELS } from '../primitives/labels.ts';

/** A user's acceptance of one vault, at the head they saw (`PROTOCOL.md` §9). */
export interface VaultAcceptance {
  /** The accepting user. */
  readonly userId: string;
  /** Their current identity key version, whose signing key signs it. */
  readonly keyVersion: number;
  /** The vault. */
  readonly vaultId: string;
  /** The head of the log the client verified right before signing. */
  readonly logSeq: number;
  /** `entryHash` of that head, as the client computed it; never the server's word. */
  readonly logHeadHash: Uint8Array;
}

/**
 * Builds the statement a user signs to accept a vault, so that it vouches for the keys its log
 * commits.
 *
 * @param acceptance The acceptance.
 * @returns Canonical message.
 */
export function vaultAcceptanceMessage(acceptance: VaultAcceptance): Uint8Array {
  return Canonical.of(LABELS.vaultAcceptance)
    .uuid(acceptance.userId)
    .u32(acceptance.keyVersion)
    .uuid(acceptance.vaultId)
    .u64(acceptance.logSeq)
    .digest32(acceptance.logHeadHash)
    .build();
}
