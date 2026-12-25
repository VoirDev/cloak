import { Canonical } from '../primitives/canonical.ts';
import { LABELS } from '../primitives/labels.ts';
import { keysDigest, type PublicKeys } from './publicKeys.ts';

/** A replacement of one's own identity keys (`PROTOCOL.md` §5.6). */
export interface KeyReplacement {
  /** The new key version, whose signing key signs the statement. */
  readonly keys: PublicKeys;
  /** Unix time in seconds after which the server refuses the statement. */
  readonly notAfter: number;
}

/**
 * Builds the statement a user signs with their new signing key when they replace their keys. Its time
 * limit keeps anyone from sending the request later.
 *
 * @param replacement The replacement.
 * @returns Canonical message.
 */
export function keyReplacementMessage(replacement: KeyReplacement): Uint8Array {
  const { keys, notAfter } = replacement;
  return Canonical.of(LABELS.keyReplacement)
    .uuid(keys.userId)
    .u32(keys.keyVersion)
    .digest32(keysDigest(keys))
    .u64(notAfter)
    .build();
}
