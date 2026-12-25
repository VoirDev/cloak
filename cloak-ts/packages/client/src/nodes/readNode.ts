import { CloakApiError } from '../errors/CloakApiError.ts';
import { CloakNodeEndedError } from '../errors/CloakNodeEndedError.ts';
import type { DecryptedSection } from '../sections/DecryptedSection.ts';
import { readServed } from '../sections/readServed.ts';
import type { SessionContext } from '../SessionContext.ts';
import { requireAcceptedBefore } from '../vaults/requirements.ts';
import { askForNode } from './askForNode.ts';
import type { NodeAddress } from './NodeAddress.ts';
import type { NodeEnd } from './NodeEnd.ts';

/** A record as the user may read it. */
export interface DecryptedNode {
  /** Where it is. */
  readonly address: NodeAddress;
  /** Its sections, deleted, refused and missing ones too; none once it ended. */
  readonly sections: readonly DecryptedSection[];
  /** How the record ended; absent while it lives. */
  readonly ended?: NodeEnd | undefined;
}

/**
 * Reads a record (`PROTOCOL.md` §8.4).
 *
 * @param context The session.
 * @param address The record.
 * @returns The record, checked.
 * @throws {CloakApiError} `not_found` for one neither the server nor this device knows.
 */
export async function readNode(
  context: SessionContext,
  { vaultId, nodeId }: NodeAddress,
): Promise<DecryptedNode> {
  return readPart(context, { vaultId, nodeId });
}

/**
 * Reads one section of a record.
 *
 * @param context The session.
 * @param address The record.
 * @param name The section.
 * @returns The section, checked; `null` when it was never written.
 * @throws {CloakApiError} `not_found` for a record neither the server nor this device knows.
 * @throws {CloakNodeEndedError} when the record ended.
 */
export async function readSection(
  context: SessionContext,
  address: NodeAddress,
  name: string,
): Promise<DecryptedSection | null> {
  const { sections, ended } = await readPart(context, address, name);
  if (ended !== undefined) throw new CloakNodeEndedError(address.vaultId, address.nodeId, ended);
  return sections[0] ?? null;
}

/** Reads a record, or only one section of it. */
async function readPart(
  context: SessionContext,
  { vaultId, nodeId }: NodeAddress,
  name?: string,
): Promise<DecryptedNode> {
  const vault = await context.book.open(vaultId);
  requireAcceptedBefore(vault);
  const node = await askForNode(context, { vaultId, nodeId });
  const isAsked = (sectionName: string): boolean => name === undefined || sectionName === name;
  const { sections, ended } = await readServed(
    context,
    vault,
    {
      writes: (node?.writes ?? []).filter(({ sectionName }) => isAsked(sectionName)),
      ended: node?.end === undefined ? [] : [node.end],
    },
    { nodeIds: [nodeId], isExpected: ({ sectionName }) => isAsked(sectionName) },
  );
  const end = ended.get(nodeId);
  if (node === undefined && sections.length === 0 && end === undefined) {
    const detail = 'The record is not visible';
    throw new CloakApiError(404, { code: 'not_found', detail, vaultId });
  }
  return { address: { vaultId, nodeId }, sections, ...(end && { ended: end }) };
}
