package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.persistence.NodeEndsTable
import dev.voir.cloak.server.persistence.forChunks
import dev.voir.cloak.server.persistence.inChunks
import dev.voir.cloak.server.persistence.toByteString
import dev.voir.cloak.server.section.persistence.SectionsTable
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import org.jetbrains.exposed.v1.core.ResultRow
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.inList
import org.jetbrains.exposed.v1.core.isNull
import org.jetbrains.exposed.v1.core.statements.UpdateBuilder
import org.jetbrains.exposed.v1.core.vendors.ForUpdateOption
import org.jetbrains.exposed.v1.jdbc.batchUpsert
import org.jetbrains.exposed.v1.jdbc.deleteWhere
import org.jetbrains.exposed.v1.jdbc.insertIgnore
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.update
import kotlin.time.Instant

/** Reads and writes `vaults`. Every function runs in the caller's transaction. */
internal object VaultRepository {
    /**
     * Reads vaults.
     *
     * @param ids The vaults.
     * @return Those that exist, by id.
     */
    fun find(ids: Collection<VaultId>): Map<VaultId, VaultRow> =
        ids.inChunks { chunk -> VaultsTable.selectAll().where { VaultsTable.id inList chunk.map(VaultId::value) }.map { it.toRow() } }
            .associateBy(VaultRow::id)

    /**
     * Locks vaults exclusively, in id order, so requests that change several never wait for each other
     * in a circle.
     *
     * @param ids The vaults.
     * @return Those that exist, by id, as they are once locked.
     */
    fun lock(ids: Collection<VaultId>): Map<VaultId, VaultRow> =
        ids.sortedBy(VaultId::value).inChunks { chunk ->
            VaultsTable.selectAll()
                .where { VaultsTable.id inList chunk.map(VaultId::value) }
                .orderBy(VaultsTable.id)
                .forUpdate(ForUpdateOption.ForUpdate)
                .map { it.toRow() }
        }.associateBy(VaultRow::id)

    /**
     * Stores a new vault.
     *
     * @param vault The vault.
     * @return Whether it was stored; `false` when the id is taken.
     */
    fun insert(vault: VaultRow): Boolean = VaultsTable.insertIgnore { it.set(vault) }.insertedCount == 1

    /**
     * Stores what changed of vaults that exist.
     *
     * @param vaults The vaults, whole.
     */
    fun save(vaults: Collection<VaultRow>) {
        VaultsTable.batchUpsert(
            vaults,
            VaultsTable.id,
            onUpdateExclude = listOf(VaultsTable.kind, VaultsTable.createdByUserId, VaultsTable.createdAt),
            shouldReturnGeneratedValues = false,
        ) { set(it) }
    }

    /**
     * Erases vaults with everything in them, their logs and members included (`PROTOCOL.md` §5.7). Only
     * the row stays, so that the id is never free again.
     *
     * @param ids The vaults.
     * @param now The instant that counts.
     * @return How many log entries went; every vault that is not erased yet has some.
     */
    fun erase(ids: Collection<VaultId>, now: Instant): Int {
        var entries = 0
        ids.forChunks { chunk ->
            clear(chunk)
            val values = chunk.map(VaultId::value)
            VaultMembersTable.deleteWhere { VaultMembersTable.vaultId inList values }
            entries += VaultLogTable.deleteWhere { VaultLogTable.vaultId inList values }
            VaultsTable.update({ (VaultsTable.id inList values) and VaultsTable.deletedAt.isNull() }) {
                it[liveSectionCount] = 0
                it[storedEntryCount] = 0
                it[deletedAt] = now
            }
        }
        return entries
    }

    /**
     * Deletes what a deleted vault keeps no longer (`PROTOCOL.md` §12.3): everything but its row, log
     * and the members who ever accepted it.
     *
     * @param ids The vaults.
     */
    fun clearContents(ids: Collection<VaultId>) {
        ids.forChunks { chunk ->
            clear(chunk)
            VaultMembersTable.deleteWhere {
                (VaultMembersTable.vaultId inList chunk.map(VaultId::value)) and VaultMembersTable.acceptanceLogSeq.isNull()
            }
        }
    }

    /** Deletes the contents of at most one chunk of vaults: the sections before the keys they name. */
    private fun clear(chunk: List<VaultId>) {
        val ids = chunk.map(VaultId::value)
        SectionsTable.deleteWhere { SectionsTable.vaultId inList ids }
        CheckpointLeavesTable.deleteWhere { CheckpointLeavesTable.vaultId inList ids }
        NodeEndsTable.deleteWhere { NodeEndsTable.vaultId inList ids }
        VaultKeysTable.deleteWhere { VaultKeysTable.vaultId inList ids }
    }

    /**
     * Reads a vault row.
     *
     * @param row A row with every column of `vaults`.
     * @return The vault.
     */
    fun toVault(row: ResultRow): VaultRow = row.toRow()

    /** Sets every column. */
    private fun UpdateBuilder<*>.set(vault: VaultRow) {
        this[VaultsTable.id] = vault.id.value
        this[VaultsTable.kind] = vault.kind.code
        this[VaultsTable.keyVersion] = vault.keyVersion
        this[VaultsTable.logSeq] = vault.logSeq
        this[VaultsTable.logHeadHash] = vault.logHeadHash.toByteArray()
        this[VaultsTable.changeSeq] = vault.changeSeq
        this[VaultsTable.liveSectionCount] = vault.liveSections
        this[VaultsTable.storedEntryCount] = vault.storedEntries
        this[VaultsTable.deletedAt] = vault.deletedAt
        this[VaultsTable.createdByUserId] = vault.createdByUserId.value
        this[VaultsTable.createdAt] = vault.createdAt
    }

    /** Reads every column. */
    private fun ResultRow.toRow(): VaultRow =
        VaultRow(
            id = VaultId(this[VaultsTable.id]),
            kind = VaultKind.fromCode(this[VaultsTable.kind]),
            keyVersion = this[VaultsTable.keyVersion],
            logSeq = this[VaultsTable.logSeq],
            logHeadHash = this[VaultsTable.logHeadHash].toByteString(),
            changeSeq = this[VaultsTable.changeSeq],
            liveSections = this[VaultsTable.liveSectionCount],
            storedEntries = this[VaultsTable.storedEntryCount],
            createdByUserId = UserId(this[VaultsTable.createdByUserId]),
            createdAt = this[VaultsTable.createdAt],
            deletedAt = this[VaultsTable.deletedAt],
        )
}
