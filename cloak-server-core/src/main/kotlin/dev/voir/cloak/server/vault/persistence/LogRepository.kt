package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.persistence.inChunks
import dev.voir.cloak.server.persistence.toByteString
import dev.voir.cloak.server.vault.domain.LogEntry
import dev.voir.cloak.server.vault.domain.LogEntryInput
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import kotlinx.io.bytestring.ByteString
import org.jetbrains.exposed.v1.core.Op
import org.jetbrains.exposed.v1.core.ResultRow
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.greater
import org.jetbrains.exposed.v1.core.inList
import org.jetbrains.exposed.v1.core.isNotNull
import org.jetbrains.exposed.v1.core.lessEq
import org.jetbrains.exposed.v1.core.max
import org.jetbrains.exposed.v1.core.neq
import org.jetbrains.exposed.v1.core.or
import org.jetbrains.exposed.v1.jdbc.batchInsert
import org.jetbrains.exposed.v1.jdbc.select
import org.jetbrains.exposed.v1.jdbc.selectAll

/** Reads and writes `vault_log`, append-only. Every function runs in the caller's transaction. */
internal object LogRepository {
    /** Kinds of entries that commit their subject's keys. */
    private val COMMITTING_KINDS = LogEntryKind.entries.filter { it.commitsKeys }.map(LogEntryKind::code)

    /**
     * An entry to store.
     *
     * @property entry The entry.
     * @property checkpointSize Leaves of its checkpoint; `null` without one.
     */
    data class NewEntry(
        /** The entry. */
        val entry: LogEntry,
        /** Leaves of its checkpoint. */
        val checkpointSize: Int?,
    )

    /**
     * A checkpoint of the log.
     *
     * @property root The signed root.
     * @property size Number of leaves.
     */
    data class Checkpoint(
        /** The signed root. */
        val root: ByteString,
        /** Number of leaves. */
        val size: Int,
    )

    /**
     * Entries of one vault to read: those after a `seq` up to another.
     *
     * @property vaultId The vault.
     * @property after Only entries after this one.
     * @property last The last entry to read.
     */
    data class Range(
        /** The vault. */
        val vaultId: VaultId,
        /** Only entries after this one. */
        val after: Long,
        /** The last entry to read. */
        val last: Long,
    )

    /**
     * Stores new entries.
     *
     * @param entries The entries.
     */
    fun insert(entries: Collection<NewEntry>) {
        VaultLogTable.batchInsert(entries, shouldReturnGeneratedValues = false) { new ->
            val entry = new.entry
            val input = entry.input
            this[VaultLogTable.vaultId] = entry.vaultId.value
            this[VaultLogTable.seq] = input.seq
            this[VaultLogTable.kind] = input.kind.code
            this[VaultLogTable.vaultKind] = input.vaultKind?.code
            this[VaultLogTable.subjectUserId] = input.subjectUserId?.value
            this[VaultLogTable.role] = input.role?.code
            this[VaultLogTable.keyVersion] = input.keyVersion
            this[VaultLogTable.subjectKeys] = input.subjectKeys?.toByteArray()
            this[VaultLogTable.subjectKeyVersion] = input.subjectKeyVersion
            this[VaultLogTable.keyCommitment] = input.keyCommitment?.toByteArray()
            this[VaultLogTable.checkpoint] = input.checkpoint?.toByteArray()
            this[VaultLogTable.checkpointSize] = new.checkpointSize
            this[VaultLogTable.authorUserId] = entry.authorUserId.value
            this[VaultLogTable.authorKeyVersion] = input.authorKeyVersion
            this[VaultLogTable.signature] = input.signature.toByteArray()
            this[VaultLogTable.confirmation] = input.confirmationSignature?.toByteArray()
            this[VaultLogTable.entryHash] = entry.entryHash.toByteArray()
            this[VaultLogTable.createdAt] = entry.createdAt
        }
    }

    /**
     * Reads entries of several vaults.
     *
     * @param ranges The entries to read, at most a chunk of ranges.
     * @return The entries by vault, oldest first.
     */
    fun entries(ranges: Collection<Range>): Map<VaultId, List<LogEntry>> {
        val wanted = ranges.filter { it.last > it.after }
        if (wanted.isEmpty()) return emptyMap()
        return VaultLogTable.selectAll()
            .where { wanted.map(::within).reduce { all, range -> all or range } }
            .orderBy(VaultLogTable.vaultId to SortOrder.ASC, VaultLogTable.seq to SortOrder.ASC)
            .map { it.toEntry() }
            .groupBy(LogEntry::vaultId)
    }

    /** In a range. */
    private fun within(range: Range): Op<Boolean> =
        (VaultLogTable.vaultId eq range.vaultId.value) and (VaultLogTable.seq greater range.after) and (VaultLogTable.seq lessEq range.last)

    /**
     * Reads the entries of a vault that carry a checkpoint.
     *
     * @param vaultId The vault.
     * @param seqs The entries asked about.
     * @return The checkpoints that exist, by `seq`.
     */
    fun checkpoints(vaultId: VaultId, seqs: Collection<Long>): Map<Long, Checkpoint> =
        seqs.inChunks { chunk ->
            VaultLogTable.select(VaultLogTable.seq, VaultLogTable.checkpoint, VaultLogTable.checkpointSize)
                .where { (VaultLogTable.vaultId eq vaultId.value) and (VaultLogTable.seq inList chunk) and VaultLogTable.checkpoint.isNotNull() }
                .map {
                    it[VaultLogTable.seq] to
                        Checkpoint(checkNotNull(it[VaultLogTable.checkpoint]).toByteString(), checkNotNull(it[VaultLogTable.checkpointSize]))
                }
        }.toMap()

    /**
     * The `entryHash` of an entry that is a head: any but `vault_deleted` (`PROTOCOL.md` §7.1).
     *
     * @param vaultId The vault.
     * @param seq The entry.
     * @return Its hash, or `null` when there is no such head.
     */
    fun head(vaultId: VaultId, seq: Long): ByteString? =
        VaultLogTable.select(VaultLogTable.entryHash)
            .where { (VaultLogTable.vaultId eq vaultId.value) and (VaultLogTable.seq eq seq) and (VaultLogTable.kind neq LogEntryKind.VAULT_DELETED.code) }
            .singleOrNull()
            ?.let { it[VaultLogTable.entryHash].toByteString() }

    /**
     * The entry that last committed a user's keys in a vault: from there on they can accept it with those
     * (`PROTOCOL.md` §9).
     *
     * @param vaultId The vault.
     * @param userId A member.
     * @return Its `seq`, or `null` when there is none.
     */
    fun committedAt(vaultId: VaultId, userId: UserId): Long? {
        val last = VaultLogTable.seq.max()
        return VaultLogTable.select(last)
            .where {
                (VaultLogTable.vaultId eq vaultId.value) and (VaultLogTable.subjectUserId eq userId.value) and
                    (VaultLogTable.kind inList COMMITTING_KINDS)
            }
            .single()[last]
    }

    /**
     * The newest key version a log ever committed for some people.
     *
     * @param vaultId The vault.
     * @param userIds The people.
     * @return The versions, where the log committed one.
     */
    fun newestCommittedVersions(vaultId: VaultId, userIds: Collection<UserId>): Map<UserId, Int> {
        val newest = VaultLogTable.subjectKeyVersion.max()
        return userIds.inChunks { chunk ->
            VaultLogTable.select(VaultLogTable.subjectUserId, newest)
                .where { (VaultLogTable.vaultId eq vaultId.value) and (VaultLogTable.subjectUserId inList chunk.map(UserId::value)) }
                .groupBy(VaultLogTable.subjectUserId)
                .map { UserId(checkNotNull(it[VaultLogTable.subjectUserId])) to checkNotNull(it[newest]) }
        }.toMap()
    }

    /**
     * Where a former member's view of a log ends: at the entry that last ended their membership.
     *
     * @param vaultId The vault.
     * @param userId A user who is no member now.
     * @return The `seq`, or `null` when they never were one.
     */
    fun endOfMembership(vaultId: VaultId, userId: UserId): Long? {
        val removed = VaultLogTable.seq.max()
        return VaultLogTable.select(removed)
            .where {
                (VaultLogTable.vaultId eq vaultId.value) and (VaultLogTable.subjectUserId eq userId.value) and
                    (VaultLogTable.kind eq LogEntryKind.MEMBER_REMOVED.code)
            }
            .single()[removed]
    }

    /** Reads an entry. */
    private fun ResultRow.toEntry(): LogEntry =
        LogEntry(
            vaultId = VaultId(this[VaultLogTable.vaultId]),
            input = LogEntryInput(
                seq = this[VaultLogTable.seq],
                kind = LogEntryKind.fromCode(this[VaultLogTable.kind]),
                subjectUserId = this[VaultLogTable.subjectUserId]?.let(::UserId),
                role = this[VaultLogTable.role]?.let(Role::fromCode),
                keyVersion = this[VaultLogTable.keyVersion],
                subjectKeys = this[VaultLogTable.subjectKeys]?.toByteString(),
                subjectKeyVersion = this[VaultLogTable.subjectKeyVersion],
                keyCommitment = this[VaultLogTable.keyCommitment]?.toByteString(),
                checkpoint = this[VaultLogTable.checkpoint]?.toByteString(),
                authorKeyVersion = this[VaultLogTable.authorKeyVersion],
                signature = this[VaultLogTable.signature].toByteString(),
                vaultKind = this[VaultLogTable.vaultKind]?.let(VaultKind::fromCode),
                confirmationSignature = this[VaultLogTable.confirmation]?.toByteString(),
            ),
            authorUserId = UserId(this[VaultLogTable.authorUserId]),
            entryHash = this[VaultLogTable.entryHash].toByteString(),
            createdAt = this[VaultLogTable.createdAt],
        )
}
