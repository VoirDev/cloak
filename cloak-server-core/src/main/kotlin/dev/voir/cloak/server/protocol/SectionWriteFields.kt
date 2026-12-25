package dev.voir.cloak.server.protocol

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.vault.domain.VaultId
import kotlinx.io.bytestring.ByteString

/**
 * The fields of a section write's signed message (`PROTOCOL.md` §8.2).
 *
 * @property vaultId Vault the section lives in.
 * @property nodeId Node of the section.
 * @property sectionName Section name.
 * @property vaultKeyVersion Vault key version that encrypts the content.
 * @property dataVersion Version this write creates.
 * @property deleted Whether the write deletes the section.
 * @property logSeq Log head the writer verified.
 * @property logHeadHash `entryHash` of that head.
 * @property previousWriteHash `writeHash` of the previous write; `null` for the first.
 * @property writerUserId Writer.
 * @property writerKeyVersion The writer's identity key version that signs.
 * @property ciphertextHash SHA-256 of the section ciphertext, which the message signs in its place;
 *   `null` for a deletion. A write's header carries it, so the message is rebuilt without the ciphertext.
 */
internal data class SectionWriteFields(
    /** Vault the section lives in. */
    val vaultId: VaultId,
    /** Node of the section. */
    val nodeId: NodeId,
    /** Section name. */
    val sectionName: SectionName,
    /** Vault key version of the content. */
    val vaultKeyVersion: Int,
    /** Version this write creates. */
    val dataVersion: Long,
    /** Whether the write deletes the section. */
    val deleted: Boolean,
    /** Log head the writer verified. */
    val logSeq: Long,
    /** Hash of that head. */
    val logHeadHash: ByteString,
    /** Hash of the previous write. */
    val previousWriteHash: ByteString?,
    /** Writer. */
    val writerUserId: UserId,
    /** The writer's key version. */
    val writerKeyVersion: Int,
    /** SHA-256 of the ciphertext. */
    val ciphertextHash: ByteString?,
)
