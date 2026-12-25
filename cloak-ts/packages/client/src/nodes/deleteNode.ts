import { toBase64Url } from '@voirdev/cloak-crypto';

import type { ServedHeader } from '../api/shapes.ts';
import { CloakApiError } from '../errors/CloakApiError.ts';
import { CloakNodeEndedError } from '../errors/CloakNodeEndedError.ts';
import { hashed } from '../sections/judgeWrites.ts';
import { requireWritable } from '../sections/requireWritable.ts';
import type { SessionContext } from '../SessionContext.ts';
import { applyChanges, positionOf, retrying } from '../vaults/applyChanges.ts';
import { ChangeRequest } from '../vaults/ChangeRequest.ts';
import type { OpenVault } from '../vaults/OpenVault.ts';
import { askForNode } from './askForNode.ts';
import type { NodeAddress } from './NodeAddress.ts';
import type { NodeEnd } from './NodeEnd.ts';
import { readNode, type DecryptedNode } from './readNode.ts';
import { isBehindMarks, requireShown } from './shownSections.ts';

/** What the deletion of a record is based on. */
export interface DeleteNodeOptions {
  /** The record as the user was shown it. */
  readonly basedOn: DecryptedNode;
  /**
   * Whether to delete it although sections read `'refused'` or `'missing'`. Set it only when the user
   * chose exactly that: others may still read what they lose.
   */
  readonly replaceRefused?: boolean | undefined;
}

/** A node about to be deleted, as the server has it. */
interface EndingNode {
  /** Its verified vault. */
  readonly vault: OpenVault;
  /** Its sections' latest writes; `undefined` once it has ended. */
  readonly writes?: readonly ServedHeader[] | undefined;
  /** How it ended, as judged; `undefined` while it lives. */
  readonly ended?: NodeEnd | undefined;
}

/**
 * Deletes a record for good, by one signature (`PROTOCOL.md` §8.5). One that a member deleted already
 * has nothing left to do.
 *
 * @param context The session.
 * @param address The record.
 * @param options What the user was shown.
 * @throws {CloakConflictError} when a section changed since.
 * @throws {CloakNodeEndedError} when the service says that it removed the record: nobody signed that.
 */
export async function deleteNode(
  context: SessionContext,
  address: NodeAddress,
  { basedOn, replaceRefused = false }: DeleteNodeOptions,
): Promise<void> {
  const { keyring, self } = context;
  await retrying(
    {
      read: () => readEnding(context, address),
      at: (node) => `${positionOf(keyring, node.vault)};${textOf(node)}`,
    },
    async ({ vault, writes, ended }) => {
      if (ended?.by === 'service')
        throw new CloakNodeEndedError(address.vaultId, address.nodeId, ended);
      if (writes === undefined) return;
      requireWritable(context, vault, address.nodeId);
      const live = await requireShown(context, vault, address, writes, basedOn, replaceRefused);
      const request = new ChangeRequest(self, keyring.trust, vault.id, vault.state);
      request.deleteNode(address.nodeId, live);
      await applyChanges(context, { request, vault });
    },
  );
}

/**
 * Reads a node to end it.
 *
 * @param context The session.
 * @param address The node.
 * @returns It with its vault.
 * @throws {CloakApiError} `not_found` for an id the server does not know.
 */
async function readEnding(
  context: SessionContext,
  { vaultId, nodeId }: NodeAddress,
): Promise<EndingNode> {
  const vault = await context.book.open(vaultId);
  let node = await askForNode(context, { vaultId, nodeId });
  const isLiving = node?.end === undefined;
  if (isLiving && (await isBehindMarks(context, vault, nodeId, node?.writes.map(hashed) ?? [])))
    node = await askForNode(context, { vaultId, nodeId });
  if (node === undefined) {
    const detail = 'The record is not visible';
    throw new CloakApiError(404, { code: 'not_found', detail, vaultId });
  }
  if (node.end !== undefined) {
    // Judged, so that this device remembers how it ended.
    const { ended } = await readNode(context, { vaultId, nodeId });
    if (ended === undefined) throw new CloakApiError(200, undefined);
    return { vault, ended };
  }
  return { vault, writes: node.writes.map(hashed) };
}

/** A node's latest writes as one text that changes with them. */
function textOf({ writes }: EndingNode): string {
  if (writes === undefined) return 'ended';
  return writes.map((write) => `${write.sectionName}=${toBase64Url(write.writeHash)}`).join();
}
