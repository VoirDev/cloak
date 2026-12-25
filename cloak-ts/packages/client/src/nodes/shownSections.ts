import { toBase64Url } from '@voirdev/cloak-crypto';

import type { ServedHeader } from '../api/shapes.ts';
import { CloakConflictError, type SectionConflict } from '../errors/CloakConflictError.ts';
import { CloakInputError } from '../errors/CloakInputError.ts';
import { CloakSectionError } from '../errors/CloakSectionError.ts';
import { recordsOf } from '../sections/judgeWrites.ts';
import { contradictions } from '../sections/requireWritable.ts';
import { placeKey, placeOf, readMarks } from '../sections/sectionMarks.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { OpenVault } from '../vaults/OpenVault.ts';
import type { NodeAddress } from './NodeAddress.ts';
import { readSection, type DecryptedNode } from './readNode.ts';

/**
 * Requires that a node's live sections are the ones the user was shown and could read, before it is
 * deleted or moved (`PROTOCOL.md` §8.5, §12.5).
 *
 * @param context The session.
 * @param vault The node's verified vault.
 * @param address The node.
 * @param stored Its sections' latest writes, just read.
 * @param shown The record as the user was shown it.
 * @param isChosen Whether the user chose to go on although some were refused or missing.
 * @returns The live sections.
 * @throws {CloakConflictError} when one changed since.
 * @throws {CloakSectionError} `refused_basis`, `missing_basis`, or `rollback` or `fork` against what
 *   this device saw.
 */
export async function requireShown(
  context: SessionContext,
  vault: OpenVault,
  address: NodeAddress,
  stored: readonly ServedHeader[],
  shown: DecryptedNode,
  isChosen: boolean,
): Promise<readonly ServedHeader[]> {
  const { vaultId, nodeId } = address;
  if (shown.address.vaultId !== vaultId || shown.address.nodeId !== nodeId)
    throw new CloakInputError('`basedOn` is another record');
  const writes = new Map(stored.map((write) => [placeKey(write), write]));
  const refusals = await contradictions(context, vault, stored, writes);
  for (const [key, reason] of refusals)
    throw new CloakSectionError(reason, vaultId, nodeId, [placeOf(key).sectionName]);

  const live = stored.filter(({ deleted }) => !deleted);
  const byName = new Map(shown.sections.map((section) => [section.name, section]));
  const conflicts: SectionConflict[] = [];
  const refused: string[] = [];
  for (const { sectionName: name, writeHash } of live) {
    const seen = byName.get(name);
    const isSame =
      seen !== undefined && seen.status !== 'missing' && seen.writeHash === toBase64Url(writeHash);
    if (!isSame)
      conflicts.push({ address, name, current: await readSection(context, address, name) });
    else if (seen.status === 'refused') refused.push(name);
  }
  if (conflicts.length > 0) throw new CloakConflictError(conflicts);
  if (isChosen) return live;
  if (refused.length > 0) throw new CloakSectionError('refused_basis', vaultId, nodeId, refused);

  const hidden = await hiddenSections(context, vault, nodeId, writes);
  if (hidden.length > 0) throw new CloakSectionError('missing_basis', vaultId, nodeId, hidden);
  return live;
}

/**
 * Whether what the server stores of a node is older than what this device saw of it. When another
 * session saw it only after this one asked, asking again settles that (`PROTOCOL.md` §15 rule 3).
 *
 * @param context The session.
 * @param vault The node's verified vault.
 * @param nodeId The node.
 * @param stored Its sections' latest writes, just read.
 * @returns Whether a section is older, another one or missing.
 */
export async function isBehindMarks(
  context: SessionContext,
  vault: OpenVault,
  nodeId: string,
  stored: readonly ServedHeader[],
): Promise<boolean> {
  const writes = new Map(stored.map((write) => [placeKey(write), write]));
  return (
    (await contradictions(context, vault, stored, writes)).size > 0 ||
    (await hiddenSections(context, vault, nodeId, writes)).length > 0
  );
}

/** Names of a node's sections this device saw live and the server left out. */
async function hiddenSections(
  context: SessionContext,
  vault: OpenVault,
  nodeId: string,
  writes: ReadonlyMap<string, ServedHeader>,
): Promise<readonly string[]> {
  const marks = await readMarks(recordsOf(context, vault), vault.state, [nodeId]);
  return [...marks.sections]
    .filter(([key, { isLive }]) => isLive && placeOf(key).nodeId === nodeId && !writes.has(key))
    .map(([key]) => placeOf(key).sectionName);
}
