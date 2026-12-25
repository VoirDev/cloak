import { toBase64Url } from '@voirdev/cloak-crypto';

import type { ServedHeader } from '../api/shapes.ts';
import { isCloakApiError } from '../errors/CloakApiError.ts';
import { CloakConflictError, type SectionConflict } from '../errors/CloakConflictError.ts';
import { CloakInputError } from '../errors/CloakInputError.ts';
import { CloakNodeEndedError } from '../errors/CloakNodeEndedError.ts';
import { CloakSectionError } from '../errors/CloakSectionError.ts';
import type { NodeAddress } from '../nodes/NodeAddress.ts';
import { readNode, readSection } from '../nodes/readNode.ts';
import type { SessionContext } from '../SessionContext.ts';
import { applyChanges, positionOf, retrying } from '../vaults/applyChanges.ts';
import { ChangeRequest } from '../vaults/ChangeRequest.ts';
import type { OpenVault } from '../vaults/OpenVault.ts';
import { encodeContent, sameContent } from './content.ts';
import { describeWrite, type DecryptedSection } from './DecryptedSection.ts';
import { judgeWrites } from './judgeWrites.ts';
import { contradictions, requireSectionNames, requireWritable } from './requireWritable.ts';
import { placeKey, type SectionPlace } from './sectionMarks.ts';
import { askForSections, type StoredSections } from './storedSections.ts';

/** What every change of a section says beside what it changes. */
export interface ChangeBasis {
  /**
   * The section as the user was shown it, as a read or an earlier write returned it; `null` when
   * they were shown none.
   */
  readonly basedOn: DecryptedSection | null;
  /**
   * Whether to replace a section that read `'refused'`. Set it only when the user chose exactly
   * that: others may still read what they lose.
   */
  readonly replaceRefused?: boolean | undefined;
}

/** What a write of one section saves. */
export interface WriteSectionOptions extends ChangeBasis {
  /** What to save, as JSON. */
  readonly content: unknown;
}

/** A change of one section: new content, or its deletion for good. */
export type SectionChange = ChangeBasis & {
  /** The record's node. */
  readonly nodeId: string;
  /** Section name. */
  readonly name: string;
} & (
    | {
        /** What to save, as JSON. */
        readonly content: unknown;
        /** Not a deletion. */
        readonly deleted?: false | undefined;
      }
    | {
        /** Deletes the section. */
        readonly deleted: true;
      }
  );

/** A change, checked and encoded. */
interface Wanted extends SectionPlace {
  /** What to save, and its bytes; absent for a deletion. */
  readonly saved?: { readonly value: unknown; readonly bytes: Uint8Array } | undefined;
  /** `writeHash` of the write the user was shown; absent when they were shown no live section. */
  readonly basis?: string | undefined;
}

/** What a change is compared with. */
interface Stored {
  /** The vault. */
  readonly vault: OpenVault;
  /** The sections as the server stores them. */
  readonly sections: StoredSections;
}

/**
 * Changes sections of one vault in one request (`PROTOCOL.md` §8.3).
 *
 * @param context The session.
 * @param vaultId The vault.
 * @param changes The changes, one per section.
 * @returns Each section as it is now, in the order of the changes.
 * @throws {CloakConflictError} when someone changed a section since the user was shown it.
 */
export async function writeSections(
  context: SessionContext,
  vaultId: string,
  changes: readonly SectionChange[],
): Promise<readonly DecryptedSection[]> {
  const { book, keyring, keys, self } = context;
  const wanted = changes.map((change) => prepare(vaultId, change));
  if (new Set(wanted.map(placeKey)).size < wanted.length)
    throw new CloakInputError('A section is changed once in one call');
  if (wanted.length === 0) return [];

  const read = async (): Promise<Stored> => {
    const vault = await book.open(vaultId);
    requireWritable(context, vault);
    let sections = await askForSections(context, vaultId, wanted);
    let refusals = await contradictions(context, vault, wanted, sections.writes);
    if (refusals.size > 0) {
      // Another session may have seen something newer after these were asked for (§15 rule 3).
      sections = await askForSections(context, vaultId, wanted);
      refusals = await contradictions(context, vault, wanted, sections.writes);
    }
    for (const nodeId of sections.ended.keys()) await requireLiving(context, { vaultId, nodeId });
    for (const place of wanted) {
      const refusal = refusals.get(placeKey(place));
      if (refusal !== undefined)
        throw new CloakSectionError(refusal, vaultId, place.nodeId, [place.sectionName]);
    }
    return { vault, sections };
  };
  const at = ({ vault, sections }: Stored): string =>
    `${positionOf(keyring, vault)};${textOf(sections.writes)}`;

  return retrying({ read, at }, async ({ vault, sections }) => {
    const { done, open } = await compare(context, vault, wanted, sections.writes);
    if (open.length > 0) {
      const { key } = await keys.current(vault);
      const request = new ChangeRequest(self, keyring.trust, vaultId, vault.state);
      for (const change of open) {
        const { nodeId, sectionName, saved } = change;
        request.write(key, {
          nodeId,
          createsNode: false,
          sectionName,
          content: saved?.bytes,
          latest: sections.writes.get(placeKey(change)),
        });
      }
      try {
        await applyChanges(context, { request, vault });
      } catch (error: unknown) {
        throw explained(error, vaultId, open);
      }
      const now = new Date();
      for (const [index, header] of request.writes.entries()) {
        const section = describeWrite(header, now, keyring);
        const content = open[index]?.saved?.value;
        done.set(
          placeKey(header),
          header.deleted
            ? { ...section, status: 'deleted' }
            : { ...section, status: 'ok', content },
        );
      }
    }
    return wanted.map((change) => {
      const section = done.get(placeKey(change));
      if (section === undefined) throw new RangeError('A change has one result');
      return section;
    });
  });
}

/**
 * Compares changes with what the sections hold now (`PROTOCOL.md` §8.3).
 *
 * @returns Those that are done already, as the section is, and those left to make.
 * @throws {CloakConflictError} when one is based on something else than what is there.
 */
async function compare(
  context: SessionContext,
  vault: OpenVault,
  wanted: readonly Wanted[],
  writes: ReadonlyMap<string, ServedHeader>,
): Promise<{ readonly done: Map<string, DecryptedSection>; readonly open: readonly Wanted[] }> {
  const { id: vaultId } = vault;
  const done = new Map<string, DecryptedSection>();
  const open: Wanted[] = [];
  const conflicts: SectionConflict[] = [];
  // A write chains to a deletion the user was not shown only when it stands. Otherwise a server that
  // makes one up again and again would collect several signed versions of the same change.
  const deletions = wanted.flatMap((change) => {
    const latest = writes.get(placeKey(change));
    return change.basis === undefined && latest?.deleted === true ? [latest] : [];
  });
  const judged = await judgeWrites(context, vault, deletions);
  const refused = new Set(
    deletions.filter((_, index) => judged[index]?.refusal !== undefined).map(placeKey),
  );
  for (const change of wanted) {
    const { nodeId, sectionName: name, basis, saved } = change;
    const latest = writes.get(placeKey(change));
    const isLive = latest?.deleted === false;
    const agrees =
      basis === undefined
        ? !isLive && !refused.has(placeKey(change))
        : latest !== undefined && basis === toBase64Url(latest.writeHash);
    if (agrees && (isLive || saved !== undefined)) {
      open.push(change);
      continue;
    }
    const address = { vaultId, nodeId };
    const current = await readSection(context, address, name);
    if (current !== null && isDone(change, current)) done.set(placeKey(change), current);
    else if (agrees) throw new CloakInputError('There is no section to delete');
    else conflicts.push({ address, name, current });
  }
  if (conflicts.length > 0) throw new CloakConflictError(conflicts);
  return { done, open };
}

/** Whether a section already is what a change makes of it. */
function isDone({ saved }: Wanted, current: DecryptedSection): boolean {
  if (saved === undefined) return current.status === 'deleted';
  return current.status === 'ok' && sameContent(current.content, saved.value);
}

/** Refuses a write to a node the server says has ended. */
async function requireLiving(context: SessionContext, address: NodeAddress): Promise<void> {
  const { ended } = await readNode(context, address);
  if (ended !== undefined) throw new CloakNodeEndedError(address.vaultId, address.nodeId, ended);
}

/** The server's refusal to leave a node without a section, as the application gets it. */
function explained(error: unknown, vaultId: string, changes: readonly Wanted[]): unknown {
  if (!isCloakApiError(error, 'validation_failed')) return error;
  if (!error.fieldErrors.some(({ code }) => code === 'last_section')) return error;
  const nodeId = changes[error.change ?? 0]?.nodeId;
  const names = changes
    .filter((change) => change.nodeId === nodeId && change.saved === undefined)
    .map(({ sectionName }) => sectionName);
  return new CloakSectionError('last_section', vaultId, nodeId, names);
}

/** Checks a change before anything is asked of the server. */
function prepare(vaultId: string, change: SectionChange): Wanted {
  const { nodeId, name, deleted } = change;
  requireSectionNames([name]);
  return {
    nodeId,
    sectionName: name,
    basis: basisOf(change, { vaultId, nodeId }, name),
    ...(deleted === true
      ? {}
      : { saved: { value: change.content, bytes: encodeContent(change.content) } }),
  };
}

/**
 * The write a change is based on.
 *
 * @returns Its `writeHash`; `undefined` when the user was shown no live section.
 * @throws {CloakSectionError} `refused_basis` for one they could not read, unless they chose so, and
 *   `missing_basis` for one the server hid.
 */
function basisOf(
  { basedOn, replaceRefused }: ChangeBasis,
  { vaultId, nodeId }: NodeAddress,
  name: string,
): string | undefined {
  // Left out by mistake it must not pass for "shown nothing".
  if ((basedOn as unknown) === undefined)
    throw new CloakInputError(
      'A change says what it is based on: `basedOn` is the section or null',
    );
  if (basedOn === null) return undefined;
  const { address } = basedOn;
  if (address.vaultId !== vaultId || address.nodeId !== nodeId || basedOn.name !== name)
    throw new CloakInputError('`basedOn` is another section');
  switch (basedOn.status) {
    case 'ok':
      return basedOn.writeHash;
    case 'deleted':
      return undefined;
    case 'refused':
      if (replaceRefused === true) return basedOn.writeHash;
      throw new CloakSectionError('refused_basis', vaultId, nodeId, [name]);
    case 'missing':
      throw new CloakSectionError('missing_basis', vaultId, nodeId, [name]);
  }
}

/** Latest writes as one text that changes with them. */
function textOf(writes: ReadonlyMap<string, ServedHeader>): string {
  return [...writes].map(([key, { writeHash }]) => `${key}=${toBase64Url(writeHash)}`).join();
}
