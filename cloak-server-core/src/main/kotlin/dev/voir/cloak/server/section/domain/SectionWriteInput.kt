package dev.voir.cloak.server.section.domain

import dev.voir.cloak.server.node.domain.NodeId
import kotlinx.io.bytestring.ByteString

/**
 * The signed fields of one section write, a deletion included, as its writer sends them
 * (`PROTOCOL.md` §8.2). The writer is the caller.
 *
 * @property nodeId Node of the section.
 * @property sectionName Section name.
 * @property vaultKeyVersion Version of the vault key that encrypts the content.
 * @property dataVersion 1 for the first write, and one more for each later one.
 * @property deleted Whether the write deletes the section.
 * @property logSeq Head of the vault log the writer verified right before.
 * @property logHeadHash Hash of that head.
 * @property previousWriteHash `writeHash` of the section's previous write; `null` for the first.
 * @property writerKeyVersion The writer's key version that signed.
 * @property ciphertext The encrypted content; `null` for a deletion.
 * @property signature Signature over the canonical write.
 */
public data class SectionWriteInput(
    /** Node of the section. */
    public val nodeId: NodeId,
    /** Section name. */
    public val sectionName: SectionName,
    /** Version of the vault key that encrypts the content. */
    public val vaultKeyVersion: Int,
    /** 1 for the first write, and one more for each later one. */
    public val dataVersion: Long,
    /** Whether the write deletes the section. */
    public val deleted: Boolean,
    /** Head of the vault log the writer verified right before. */
    public val logSeq: Long,
    /** Hash of that head. */
    public val logHeadHash: ByteString,
    /** `writeHash` of the section's previous write; `null` for the first. */
    public val previousWriteHash: ByteString?,
    /** The writer's key version that signed. */
    public val writerKeyVersion: Int,
    /** The encrypted content; `null` for a deletion. */
    public val ciphertext: ByteString?,
    /** Signature over the canonical write. */
    public val signature: ByteString,
)
