import { CloakCryptoError } from '../CloakCryptoError.ts';
import { isWellFormed, utf8 } from '../primitives/bytes.ts';
import { uuidV5 } from '../primitives/uuidV5.ts';

/**
 * The namespace of Cloak user ids (`PROTOCOL.md` §5.0): UUIDv5 of the URL namespace and
 * `urn:cloak:v1:user`.
 */
export const USER_NAMESPACE = '715ec4b7-23ef-5724-a2a7-6bd5871ab13d';

/** Longest host user id, in UTF-8 bytes. */
const MAX_HOST_USER_ID_BYTES = 255;

/**
 * Derives a user's Cloak id from the host application's id of them (`PROTOCOL.md` §5.0):
 * `UUIDv5(USER_NAMESPACE, hostUserId)`, lowercase. Signed messages, the log and the API name users
 * by it; the host only ever sees its own ids.
 *
 * @param hostUserId The host's id of the user, exactly as its authentication gives it.
 * @returns The user's Cloak id.
 * @throws {CloakCryptoError} `invalid_format` when the id is empty, longer than 255 bytes, holds
 *   U+0000, or is not well-formed Unicode: `TextEncoder` would write U+FFFD for a lone surrogate, so two host ids
 *   would derive one user id.
 */
export function cloakUserId(hostUserId: string): string {
  if (!isWellFormed(hostUserId) || hostUserId.includes('\0')) {
    throw new CloakCryptoError(
      'invalid_format',
      'A host user id is well-formed Unicode without U+0000',
    );
  }
  const name = utf8(hostUserId);
  if (name.length === 0 || name.length > MAX_HOST_USER_ID_BYTES) {
    throw new CloakCryptoError('invalid_format', 'A host user id has 1 to 255 bytes');
  }
  return uuidV5(USER_NAMESPACE, name);
}
