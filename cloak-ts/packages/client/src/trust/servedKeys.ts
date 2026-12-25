import {
  cloakUserId,
  followKeyChain,
  verifyKeyStatement,
  type PublicKeys,
} from '@voirdev/cloak-crypto';

import { userKeysBatch, type UserKeys } from '../api/shapes.ts';
import { answer, type CloakApi } from '../api/transport.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';

/** Most people one request asks about. */
const BATCH = 100;

/** What a person's served statements prove, read from their first version. */
export type ServedChain =
  | {
      /** Discriminant. */
      readonly ok: true;
      /** Verified key versions, from the first to the newest. */
      readonly chain: readonly PublicKeys[];
    }
  | {
      /** Discriminant. */
      readonly ok: false;
      /** Version whose statement is missing or does not hold. */
      readonly keyVersion: number;
      /** The keys served for it, if any. */
      readonly keys: PublicKeys | undefined;
    };

/**
 * Asks for people's key statements. Everyone asked about is answered exactly once.
 *
 * @param api HTTP client.
 * @param userIds Cloak ids, each once.
 * @returns The answers by Cloak id; without an entry for someone who has no identity.
 * @throws {CloakApiError} `unexpected_response` for an answer that leaves someone out, or names
 *   anyone else.
 */
export async function askForKeys(
  api: CloakApi,
  userIds: readonly string[],
): Promise<ReadonlyMap<string, UserKeys>> {
  const answers = new Map<string, UserKeys>();
  for (let start = 0; start < userIds.length; start += BATCH) {
    const batch = userIds.slice(start, start + BATCH);
    const { items, missingUserIds } = await answer(
      api.POST('/users/keys/batch-get', { body: { userIds: batch } }),
      userKeysBatch,
    );
    const answered = new Set([...items.map(({ userId }) => userId), ...missingUserIds]);
    if (
      items.length + missingUserIds.length !== batch.length ||
      batch.some((userId) => !answered.has(userId))
    )
      throw new CloakApiError(200, undefined);
    for (const item of items) answers.set(item.userId, item);
  }
  return answers;
}

/**
 * Verifies a person's statements from their first version on (`PROTOCOL.md` §5.2).
 *
 * @param served What the server gave.
 * @returns The chain, or where it breaks.
 * @throws {CloakApiError} `unexpected_response` when a statement is about someone else.
 */
export function verifiedChain(served: UserKeys): ServedChain {
  const { userId, versions } = served;
  if (versions.some(({ keys }) => keys.userId !== userId)) throw new CloakApiError(200, undefined);
  const first = versions.find(({ keys }) => keys.keyVersion === 1);
  if (first === undefined || !verifyKeyStatement(first))
    return { ok: false, keyVersion: 1, keys: first?.keys };
  const followed = followKeyChain(first.keys, versions);
  if (followed.ok) return { ok: true, chain: followed.versions };
  const { keyVersion } = followed;
  const broken = versions.find(({ keys }) => keys.keyVersion === keyVersion);
  return { ok: false, keyVersion, keys: broken?.keys };
}

/**
 * Whether a host user id derives a Cloak id (`PROTOCOL.md` §5.0).
 *
 * @param hostUserId Host user id.
 * @param userId Cloak id.
 * @returns Whether it does.
 */
export function derives(hostUserId: string, userId: string): boolean {
  try {
    return cloakUserId(hostUserId) === userId;
  } catch {
    // A name outside the bounds of §5.0 derives nothing.
    return false;
  }
}
