import { sha1 } from '@noble/hashes/legacy.js';

import { concatBytes, uuidBytes, uuidFromBytes } from './bytes.ts';

/**
 * RFC 9562 §5.5: the UUIDv5 of a name under a namespace, lowercase.
 *
 * @param namespace Namespace UUID.
 * @param name Name bytes.
 * @returns The UUID.
 */
export function uuidV5(namespace: string, name: Uint8Array): string {
  const bytes = sha1(concatBytes(uuidBytes(namespace), name)).slice(0, 16);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x50;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  return uuidFromBytes(bytes);
}
