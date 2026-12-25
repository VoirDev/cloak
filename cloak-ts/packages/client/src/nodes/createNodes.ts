import { isCloakApiError } from '../errors/CloakApiError.ts';
import { CloakInputError } from '../errors/CloakInputError.ts';
import { CloakNodeEndedError } from '../errors/CloakNodeEndedError.ts';
import { CloakNodeExistsError } from '../errors/CloakNodeExistsError.ts';
import { encodeContent, sameContent } from '../sections/content.ts';
import { requireSectionNames, requireWritable } from '../sections/requireWritable.ts';
import { isId } from '../ids.ts';
import type { SessionContext } from '../SessionContext.ts';
import { applyChanges, positionOf, retrying } from '../vaults/applyChanges.ts';
import { ChangeRequest } from '../vaults/ChangeRequest.ts';
import type { OpenVault } from '../vaults/OpenVault.ts';
import { readNode, type DecryptedNode } from './readNode.ts';

/** Contents of a new record by section name, as JSON; at least one. */
export type NewSections = Readonly<Record<string, unknown>>;

/** A record to create. */
export interface NewNode {
  /** Its node, made with `newNodeId` and stored in the application's own row before. */
  readonly nodeId: string;
  /** Its first sections. */
  readonly sections: NewSections;
}

/**
 * Creates records with their first sections in a vault (`PROTOCOL.md` §8.3), all of them or none.
 * One that exists with exactly the same content counts as made.
 *
 * @param context The session.
 * @param vaultId The vault, whose members will read them.
 * @param nodes The records.
 * @throws {CloakNodeExistsError} when some exist with something else in them.
 * @throws {CloakNodeEndedError} for an id whose record was deleted or removed.
 */
export async function createNodes(
  context: SessionContext,
  vaultId: string,
  nodes: readonly NewNode[],
): Promise<void> {
  const { book, keyring, keys, self } = context;
  const encoded = nodes.map(({ nodeId, sections }) => ({ nodeId, sections: encoding(sections) }));
  if (!nodes.every(({ nodeId }) => isId(nodeId)))
    throw new CloakInputError('A node id is a lowercase UUID, as `newNodeId` makes it');
  if (new Set(nodes.map(({ nodeId }) => nodeId)).size < nodes.length)
    throw new CloakInputError('Every record has an id of its own');
  if (nodes.length === 0) return;

  let isTaken = false;
  const read = async (): Promise<{ vault: OpenVault; existing: ReadonlySet<string> }> => {
    const vault = await book.open(vaultId);
    requireWritable(context, vault);
    // An id is new as a rule, so whether it exists is asked only once the server said so.
    const existing = isTaken ? await existingNodes(context, vaultId, nodes) : new Set<string>();
    return { vault, existing };
  };
  await retrying(
    {
      read,
      at: ({ vault, existing }) => `${positionOf(keyring, vault)};${[...existing].join()}`,
    },
    async ({ vault, existing }) => {
      const missing = encoded.filter(({ nodeId }) => !existing.has(nodeId));
      if (missing.length === 0) return;
      const { key } = await keys.current(vault);
      const request = new ChangeRequest(self, keyring.trust, vaultId, vault.state);
      for (const { nodeId, sections } of missing)
        for (const [sectionName, content] of sections)
          request.write(key, { nodeId, createsNode: true, sectionName, content });
      try {
        await applyChanges(context, { request, vault });
      } catch (error: unknown) {
        isTaken = isCloakApiError(error, 'already_exists') || isCloakApiError(error, 'node_ended');
        throw error;
      }
    },
  );
}

/** Which of the records exist already, each with exactly what was to be created. */
async function existingNodes(
  context: SessionContext,
  vaultId: string,
  nodes: readonly NewNode[],
): Promise<ReadonlySet<string>> {
  const same = new Set<string>();
  const others: string[] = [];
  for (const { nodeId, sections } of nodes) {
    const node = await readExisting(context, vaultId, nodeId);
    if (node === undefined) continue;
    if (node.ended !== undefined) throw new CloakNodeEndedError(vaultId, nodeId, node.ended);
    if (holdsExactly(node, sections)) same.add(nodeId);
    else others.push(nodeId);
  }
  if (others.length > 0)
    throw new CloakNodeExistsError(others.map((nodeId) => ({ vaultId, nodeId })));
  return same;
}

/** A record, if there is one. */
async function readExisting(
  context: SessionContext,
  vaultId: string,
  nodeId: string,
): Promise<DecryptedNode | undefined> {
  try {
    return await readNode(context, { vaultId, nodeId });
  } catch (error: unknown) {
    if (isCloakApiError(error, 'not_found')) return undefined;
    throw error;
  }
}

/** Whether a record holds these sections and no other. */
function holdsExactly({ sections: held }: DecryptedNode, sections: NewSections): boolean {
  const live = held.filter(({ status }) => status !== 'deleted');
  return (
    live.length === Object.keys(sections).length &&
    live.every(
      (section) =>
        section.status === 'ok' &&
        Object.hasOwn(sections, section.name) &&
        sameContent(section.content, sections[section.name]),
    )
  );
}

/** Checks and encodes a record's sections before anything is asked of the server. */
function encoding(sections: NewSections): readonly (readonly [string, Uint8Array])[] {
  const names = Object.keys(sections);
  if (names.length === 0) throw new CloakInputError('A record has at least one section');
  requireSectionNames(names);
  return Object.entries(sections).map(([name, value]) => [name, encodeContent(value)]);
}
