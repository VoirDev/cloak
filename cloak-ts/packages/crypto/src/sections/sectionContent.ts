import { CloakCryptoError, isCloakCryptoError } from '../CloakCryptoError.ts';
import { decryptBlob, encryptBlob } from '../primitives/blobs.ts';
import { equalBytes } from '../primitives/bytes.ts';
import { Canonical } from '../primitives/canonical.ts';
import { LABELS } from '../primitives/labels.ts';
import { pad, unpad } from '../primitives/padding.ts';
import type { VaultLogState } from '../vault/logState.ts';
import { contentKey, isCommittedKey } from '../vault/vaultKeys.ts';
import { sectionCiphertextHash, type SectionHeaderFields } from './sectionWrites.ts';

/** Where a section's content belongs; bound into its associated data (`PROTOCOL.md` §8.1). */
export interface SectionAddress {
  /** Vault the section lives in. */
  readonly vaultId: string;
  /** Node of the section. */
  readonly nodeId: string;
  /** Section name. */
  readonly sectionName: string;
  /** Vault key version that encrypts the content. */
  readonly vaultKeyVersion: number;
}

/**
 * Builds the associated data of section content, so the server cannot move ciphertext to another
 * vault, section or key version.
 *
 * @param address Vault, node, section and key version.
 * @returns Canonical associated data.
 */
export function sectionContentAd(address: SectionAddress): Uint8Array {
  return Canonical.of(LABELS.sectionContent)
    .uuid(address.vaultId)
    .uuid(address.nodeId)
    .str(address.sectionName)
    .u32(address.vaultKeyVersion)
    .build();
}

/**
 * Pads and encrypts section content with the vault's content key.
 *
 * @param vaultKey Vault key at [address].vaultKeyVersion.
 * @param address Where the content belongs.
 * @param content One JSON value in UTF-8; a client writes nothing else (`PROTOCOL.md` §8.1).
 * @param nonce Fixed nonce for tests; random by default.
 * @returns The section ciphertext.
 * @throws {CloakCryptoError} `invalid_format` when the content is not JSON.
 */
export function encryptSection(
  vaultKey: Uint8Array,
  address: SectionAddress,
  content: Uint8Array,
  nonce?: Uint8Array,
): Uint8Array {
  if (!isJson(content))
    throw new CloakCryptoError('invalid_format', 'Section content is one JSON value in UTF-8');
  return encryptBlob(
    contentKey(vaultKey, address.vaultId),
    sectionContentAd(address),
    pad(content),
    nonce,
  );
}

/**
 * Why a standing write's content is refused (`PROTOCOL.md` §8.4):
 *
 * - `bad_ciphertext`: the ciphertext does not hash to the signed `ciphertextHash`;
 * - `key_unavailable`: the reader holds no key of the version that the log commits to;
 * - `decryption_failed`, `bad_padding`: the content does not open;
 * - `bad_content`: it is not JSON.
 */
export type ContentRefusal =
  'bad_ciphertext' | 'key_unavailable' | 'decryption_failed' | 'bad_padding' | 'bad_content';

/** Outcome of opening a write's content. */
export type ContentCheck =
  | {
      /** Discriminant. */
      readonly ok: true;
      /** One JSON value in UTF-8. */
      readonly content: Uint8Array;
    }
  | {
      /** Discriminant. */
      readonly ok: false;
      /** Why the content is refused. */
      readonly reason: ContentRefusal;
    };

/** Opens JSON bytes as text; a byte order mark is no JSON and so is not skipped. */
const JSON_TEXT = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Opens the content of a write that stands (`PROTOCOL.md` §8.4) and is no deletion.
 *
 * @param header The write's header.
 * @param ciphertext The ciphertext as served.
 * @param log The verified log of the write's vault.
 * @param vaultKey The vault key of `vaultKeyVersion`, when the reader holds one.
 * @returns The content, or why it is refused.
 */
export function openSectionContent(
  header: SectionHeaderFields,
  ciphertext: Uint8Array,
  log: Pick<VaultLogState, 'commitments'>,
  vaultKey: Uint8Array | undefined,
): ContentCheck {
  const refuse = (reason: ContentRefusal): ContentCheck => ({ ok: false, reason });
  const { ciphertextHash, vaultId, vaultKeyVersion } = header;
  if (
    ciphertextHash === undefined ||
    !equalBytes(sectionCiphertextHash(ciphertext), ciphertextHash)
  )
    return refuse('bad_ciphertext');
  const committed = log.commitments.get(vaultKeyVersion);
  if (
    vaultKey === undefined ||
    committed === undefined ||
    !isCommittedKey(vaultKey, vaultId, vaultKeyVersion, committed)
  )
    return refuse('key_unavailable');
  let content: Uint8Array;
  try {
    content = unpad(
      decryptBlob(contentKey(vaultKey, vaultId), sectionContentAd(header), ciphertext),
    );
  } catch (error: unknown) {
    if (!isCloakCryptoError(error)) throw error;
    return refuse(error.code === 'bad_padding' ? 'bad_padding' : 'decryption_failed');
  }
  return isJson(content) ? { ok: true, content } : refuse('bad_content');
}

/** Whether bytes are one JSON value in UTF-8. */
function isJson(content: Uint8Array): boolean {
  try {
    JSON.parse(JSON_TEXT.decode(content));
    return true;
  } catch {
    return false;
  }
}
