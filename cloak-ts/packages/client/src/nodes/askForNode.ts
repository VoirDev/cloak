import { nodePage, type ServedEnd, type ServedWrite } from '../api/shapes.ts';
import { answer } from '../api/transport.ts';
import { isCloakApiError } from '../errors/CloakApiError.ts';
import { CloakVaultLogError } from '../errors/CloakVaultLogError.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { NodeAddress } from './NodeAddress.ts';

/** A node as the server serves it, not judged. */
export interface ServedNode {
  /** Its sections' latest writes, deletions too. */
  readonly writes: readonly ServedWrite[];
  /** Its end, when it has ended. */
  readonly end?: ServedEnd | undefined;
}

/**
 * Reads every page of a node. The server picks the pages, so each must bring sections of this node
 * not read before, and all of them together no more than a vault stores.
 *
 * @param context The session.
 * @param address The node.
 * @returns What the server has; `undefined` for an id it does not know.
 */
export async function askForNode(
  { api, server }: SessionContext,
  { vaultId, nodeId }: NodeAddress,
): Promise<ServedNode | undefined> {
  const limits = await server.limits();
  const writes = new Map<string, ServedWrite>();
  let cursor: string | undefined;
  try {
    do {
      const query = cursor === undefined ? {} : { cursor };
      const page = await answer(
        api.GET('/vaults/{vaultId}/nodes/{nodeId}', {
          params: { path: { vaultId, nodeId }, query },
        }),
        nodePage,
      );
      const { sections, end } = page;
      cursor = page.nextCursor;
      const bytes = sections.reduce((sum, write) => sum + (write.ciphertext?.length ?? 0), 0);
      const isHonest =
        page.vaultId === vaultId &&
        page.nodeId === nodeId &&
        bytes <= limits.maxPageBytes &&
        (cursor === undefined || sections.length > 0) &&
        writes.size + sections.length <= limits.maxStoredEntriesPerVault &&
        (end === undefined || (end.nodeId === nodeId && sections.length === 0)) &&
        sections.every(
          (write) =>
            write.vaultId === vaultId && write.nodeId === nodeId && !writes.has(write.sectionName),
        );
      if (!isHonest) throw new CloakVaultLogError(vaultId, 'state_mismatch');
      if (end !== undefined) return { writes: [], end };
      for (const write of sections) writes.set(write.sectionName, write);
    } while (cursor !== undefined);
  } catch (error: unknown) {
    if (isCloakApiError(error, 'not_found')) return undefined;
    throw error;
  }
  return { writes: [...writes.values()] };
}
