import { equalBytes, isSectionName, roleIncludes } from '@voirdev/cloak-crypto';

import type { ServedHeader } from '../api/shapes.ts';
import { CloakInputError } from '../errors/CloakInputError.ts';
import { CloakSectionError, type CloakSectionErrorReason } from '../errors/CloakSectionError.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { OpenVault } from '../vaults/OpenVault.ts';
import { requireAccepted, requireGenuineHolders } from '../vaults/requirements.ts';
import { recordsOf } from './judgeWrites.ts';
import { placeKey, readMarks, type SectionPlace } from './sectionMarks.ts';

/**
 * Requires that readers would accept a write of the user in a vault (`PROTOCOL.md` §8.3), before
 * the server hears of it.
 *
 * @param context The session.
 * @param vault The verified vault.
 * @param nodeId The node to write, when it is one.
 * @throws {CloakNotAcceptedError} when the user has not accepted the vault with their current keys.
 * @throws {CloakSectionError} `not_an_editor`.
 */
export function requireWritable(
  { keyring }: SessionContext,
  vault: OpenVault,
  nodeId?: string,
): void {
  requireAccepted(vault);
  if (!roleIncludes(vault.me.role, 'editor'))
    throw new CloakSectionError('not_an_editor', vault.id, nodeId);
  requireGenuineHolders(vault, keyring);
}

/**
 * Requires section names of the form the protocol takes (`PROTOCOL.md` §8.1).
 *
 * @param names The names.
 */
export function requireSectionNames(names: readonly string[]): void {
  if (!names.every((name) => isSectionName(name)))
    throw new CloakInputError('This is no section name (`PROTOCOL.md` §8.1)');
}

/**
 * How what the server stores of a section contradicts what this device saw of it: a write on top of
 * that would bury a newer one the server hides (`PROTOCOL.md` §8.3).
 *
 * @param context The session.
 * @param vault The verified vault.
 * @param places The sections.
 * @param writes Their latest writes as stored, by {@link placeKey}.
 * @returns The refusal of each section that contradicts, by {@link placeKey}.
 */
export async function contradictions(
  context: SessionContext,
  vault: OpenVault,
  places: readonly SectionPlace[],
  writes: ReadonlyMap<string, ServedHeader>,
): Promise<ReadonlyMap<string, CloakSectionErrorReason>> {
  const marks = await readMarks(
    recordsOf(context, vault),
    vault.state,
    places.map(({ nodeId }) => nodeId),
  );
  const refusals = new Map<string, CloakSectionErrorReason>();
  for (const place of places) {
    const key = placeKey(place);
    const mark = marks.sections.get(key);
    const write = writes.get(key);
    if (marks.ended.has(place.nodeId)) refusals.set(key, 'rollback');
    if (mark === undefined) continue;
    if (write === undefined || write.dataVersion < mark.dataVersion) refusals.set(key, 'rollback');
    else if (write.dataVersion === mark.dataVersion && !equalBytes(write.writeHash, mark.writeHash))
      refusals.set(key, 'fork');
  }
  return refusals;
}
