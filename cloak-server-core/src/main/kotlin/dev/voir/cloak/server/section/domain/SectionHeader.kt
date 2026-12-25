package dev.voir.cloak.server.section.domain

import dev.voir.cloak.server.identity.domain.UserId
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString

/**
 * A stored write without its ciphertext (`PROTOCOL.md` §8.2): enough to check its signature and
 * whether it stands.
 *
 * @property section The section.
 * @property vaultKeyVersion Version of the vault key that encrypts the content.
 * @property dataVersion 1 for the first write, and one more for each later one.
 * @property deleted Whether the write deletes the section.
 * @property logSeq Head of the vault log the writer verified right before.
 * @property logHeadHash Hash of that head.
 * @property previousWriteHash `writeHash` of the section's previous write; `null` for the first.
 * @property writerUserId Who wrote it.
 * @property writerKeyVersion The writer's key version that signed.
 * @property ciphertextHash SHA-256 of the ciphertext; `null` for a deletion.
 * @property signature Signature over the canonical write.
 * @property writeHash SHA-256 of the canonical write.
 * @property changeSeq The vault's change number of the write.
 * @property writtenAt When the server stored it.
 */
public data class SectionHeader(
    /** The section. */
    public val section: SectionRef,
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
    /** Who wrote it. */
    public val writerUserId: UserId,
    /** The writer's key version that signed. */
    public val writerKeyVersion: Int,
    /** SHA-256 of the ciphertext; `null` for a deletion. */
    public val ciphertextHash: ByteString?,
    /** Signature over the canonical write. */
    public val signature: ByteString,
    /** SHA-256 of the canonical write. */
    public val writeHash: ByteString,
    /** The vault's change number of the write. */
    public val changeSeq: Long,
    /** When the server stored it. */
    public val writtenAt: Instant,
)
