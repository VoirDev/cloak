import {
  headerWriteHash,
  openSectionContent,
  toBase64Url,
  type SectionHeaderFields,
} from '@voirdev/cloak-crypto';

import type { ServedWrite } from '../api/shapes.ts';
import type { CloakErrorKind } from '../errors/CloakErrorKind.ts';
import { refusedSectionKind, type SectionRefusal } from '../errors/CloakSectionError.ts';
import type { NodeAddress } from '../nodes/NodeAddress.ts';
import type { SessionContext } from '../SessionContext.ts';
import type { Keyring } from '../trust/Keyring.ts';
import type { OpenVault } from '../vaults/OpenVault.ts';
import { decodeContent } from './content.ts';
import type { SectionPlace } from './sectionMarks.ts';

/** Which section it is. */
interface SectionName {
  /** The record it belongs to. */
  readonly address: NodeAddress;
  /** Section name. */
  readonly name: string;
}

/** A section with the write that last changed it. */
export interface WrittenSection extends SectionName {
  /** Data version of that write. */
  readonly dataVersion: number;
  /** Its `writeHash`, as base64url. */
  readonly writeHash: string;
  /** Host user id of its writer. For a refused section it is only what the server claims. */
  readonly writerUserId: string;
  /** When it was made, by the server's word; by this device's clock right after a save. */
  readonly writtenAt: Date;
}

/**
 * A section as read and checked (`PROTOCOL.md` §8.4). Whoever wrote the content decided its shape,
 * so validate it.
 */
export type DecryptedSection =
  | (WrittenSection & {
      /** The latest write was read. */
      readonly status: 'ok';
      /** The content. */
      readonly content: unknown;
    })
  | (WrittenSection & {
      /** The latest write deleted the section. */
      readonly status: 'deleted';
    })
  | (WrittenSection & {
      /** The latest write was refused. */
      readonly status: 'refused';
      /** Why. */
      readonly reason: SectionRefusal;
      /** What an application does with it. */
      readonly kind: CloakErrorKind;
    })
  | (SectionName & {
      /** This device has seen it, and the server neither serves it nor says why. */
      readonly status: 'missing';
    });

/**
 * Describes a section by its latest write.
 *
 * @param header The write.
 * @param writtenAt When it was made.
 * @param keyring Names people.
 * @returns The description; its `writeHash` is computed, not the server's.
 */
export function describeWrite(
  header: SectionHeaderFields,
  writtenAt: Date,
  keyring: Keyring,
): WrittenSection {
  return {
    address: { vaultId: header.vaultId, nodeId: header.nodeId },
    name: header.sectionName,
    dataVersion: header.dataVersion,
    writeHash: toBase64Url(headerWriteHash(header)),
    writerUserId: keyring.nameOf(header.writerUserId),
    writtenAt,
  };
}

/**
 * A section whose latest write was refused.
 *
 * @param section The section.
 * @param reason Why.
 * @returns The section as the application gets it.
 */
export function refusedSection(section: WrittenSection, reason: SectionRefusal): DecryptedSection {
  return { ...section, status: 'refused', reason, kind: refusedSectionKind(reason) };
}

/**
 * A section this device has seen and the server does not serve.
 *
 * @param vaultId The vault.
 * @param place The section.
 * @returns The section as the application gets it.
 */
export function missingSection(vaultId: string, place: SectionPlace): DecryptedSection {
  const { nodeId, sectionName: name } = place;
  return { address: { vaultId, nodeId }, name, status: 'missing' };
}

/**
 * Opens the content of a write that stands.
 *
 * @param context The session.
 * @param vault The write's verified vault.
 * @param write The write.
 * @returns The section, refused when its content does not open.
 */
export async function openSection(
  { keyring, keys }: SessionContext,
  vault: OpenVault,
  write: ServedWrite,
): Promise<DecryptedSection> {
  const section = describeWrite(write, new Date(write.writtenAt), keyring);
  if (write.deleted) return { ...section, status: 'deleted' };
  const vaultKey = await keys.open(vault, write.vaultKeyVersion);
  const opened = openSectionContent(
    write,
    write.ciphertext ?? new Uint8Array(),
    vault.state,
    vaultKey,
  );
  if (!opened.ok) return refusedSection(section, opened.reason);
  return { ...section, status: 'ok', content: decodeContent(opened.content) };
}
