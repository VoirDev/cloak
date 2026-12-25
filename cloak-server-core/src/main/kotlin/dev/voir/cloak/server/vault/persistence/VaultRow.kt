package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString

/** A stored vault. */
internal data class VaultRow(
    /** The vault. */
    val id: VaultId,
    /** Personal or shared. */
    val kind: VaultKind,
    /** Current vault key version. */
    val keyVersion: Int,
    /** `seq` of the last log entry. */
    val logSeq: Long,
    /** `entryHash` of the last log entry. */
    val logHeadHash: ByteString,
    /** The last change number. */
    val changeSeq: Long,
    /** Sections whose latest write is not a deletion. */
    val liveSections: Int,
    /** Stored sections, deletions included, and ended nodes (`PROTOCOL.md` §13). */
    val storedEntries: Int,
    /** Creator. */
    val createdByUserId: UserId,
    /** Creation instant. */
    val createdAt: Instant,
    /** When the owner deleted the vault, or it was erased. */
    val deletedAt: Instant? = null,
) {
    /** Whether the vault is deleted: only its log and the members who accepted it remain, and once erased not even those. */
    val isDeleted: Boolean get() = deletedAt != null
}
