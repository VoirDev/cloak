package dev.voir.cloak.server.section.persistence

import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.persistence.forChunks
import dev.voir.cloak.server.persistence.inChunks
import dev.voir.cloak.server.persistence.toByteString
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.section.domain.SectionWrite
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.domain.VaultId
import org.jetbrains.exposed.v1.core.Op
import org.jetbrains.exposed.v1.core.ResultRow
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.count
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.inList
import org.jetbrains.exposed.v1.jdbc.batchUpsert
import org.jetbrains.exposed.v1.jdbc.deleteWhere
import org.jetbrains.exposed.v1.jdbc.select

/** Reads and writes `sections`. Every function runs in the caller's transaction. */
internal object SectionRepository {
    /** What [StoredSection] is read from. */
    private val STORED = listOf(
        SectionsTable.vaultId,
        SectionsTable.nodeId,
        SectionsTable.sectionName,
        SectionsTable.dataVersion,
        SectionsTable.writeHash,
        SectionsTable.deleted,
        SectionsTable.logSeq,
    )

    /**
     * How much some nodes store.
     *
     * @property live Sections whose latest write is not a deletion.
     * @property stored All sections, deletions included.
     */
    data class NodeCounts(
        /** Sections whose latest write is not a deletion. */
        val live: Int,
        /** All sections, deletions included. */
        val stored: Int,
    )

    /**
     * Counts the sections of some nodes. A node exists while it has a live one.
     *
     * @param vaultId Their vault.
     * @param nodeIds The nodes.
     * @return The counts of each that stores any.
     */
    fun counts(vaultId: VaultId, nodeIds: Collection<NodeId>): Map<NodeId, NodeCounts> {
        val sections = SectionsTable.sectionName.count()
        return nodeIds.inChunks { chunk ->
            SectionsTable.select(SectionsTable.nodeId, SectionsTable.deleted, sections)
                .where { (SectionsTable.vaultId eq vaultId.value) and (SectionsTable.nodeId inList chunk.map(NodeId::value)) }
                .groupBy(SectionsTable.nodeId, SectionsTable.deleted)
                .map { Triple(NodeId(it[SectionsTable.nodeId]), it[SectionsTable.deleted], it[sections].toInt()) }
        }.groupBy { it.first }.mapValues { (_, rows) -> NodeCounts(rows.filterNot { it.second }.sumOf { it.third }, rows.sumOf { it.third }) }
    }

    /**
     * The live sections of some nodes.
     *
     * @param vaultId Their vault.
     * @param nodeIds The nodes.
     * @return The sections.
     */
    fun liveOf(vaultId: VaultId, nodeIds: Collection<NodeId>): List<StoredSection> =
        nodeIds.inChunks { chunk ->
            SectionsTable.select(STORED)
                .where {
                    (SectionsTable.vaultId eq vaultId.value) and (SectionsTable.nodeId inList chunk.map(NodeId::value)) and
                        (SectionsTable.deleted eq false)
                }
                .map { it.toStored() }
        }

    /**
     * What is stored of some sections.
     *
     * @param sections The sections.
     * @return Those stored, deletions included.
     */
    fun stored(sections: Collection<SectionRef>): List<StoredSection> =
        sections.inChunks { chunk -> SectionsTable.select(STORED).where { among(chunk) }.map { it.toStored() } }

    /** One stored section. */
    private fun ResultRow.toStored(): StoredSection =
        StoredSection(
            ref = SectionsTable.refOf(this),
            dataVersion = this[SectionsTable.dataVersion],
            writeHash = this[SectionsTable.writeHash].toByteString(),
            deleted = this[SectionsTable.deleted],
            logSeq = this[SectionsTable.logSeq],
        )

    /**
     * Stores writes, each in place of its section's previous one.
     *
     * @param writes At most one per section.
     */
    fun save(writes: Collection<SectionWrite>) {
        SectionsTable.batchUpsert(
            writes,
            SectionsTable.vaultId,
            SectionsTable.nodeId,
            SectionsTable.sectionName,
            shouldReturnGeneratedValues = false,
        ) { write ->
            val header = write.header
            this[SectionsTable.vaultId] = header.section.vaultId.value
            this[SectionsTable.nodeId] = header.section.nodeId.value
            this[SectionsTable.sectionName] = header.section.sectionName.value
            this[SectionsTable.vaultKeyVersion] = header.vaultKeyVersion
            this[SectionsTable.dataVersion] = header.dataVersion
            this[SectionsTable.deleted] = header.deleted
            this[SectionsTable.logSeq] = header.logSeq
            this[SectionsTable.logHeadHash] = header.logHeadHash.toByteArray()
            this[SectionsTable.previousWriteHash] = header.previousWriteHash?.toByteArray()
            this[SectionsTable.writerUserId] = header.writerUserId.value
            this[SectionsTable.writerKeyVersion] = header.writerKeyVersion
            this[SectionsTable.ciphertext] = write.ciphertext?.toByteArray()
            this[SectionsTable.ciphertextHash] = header.ciphertextHash?.toByteArray()
            this[SectionsTable.signature] = header.signature.toByteArray()
            this[SectionsTable.writeHash] = header.writeHash.toByteArray()
            this[SectionsTable.changeSeq] = header.changeSeq
            this[SectionsTable.writtenAt] = header.writtenAt
        }
    }

    /**
     * The latest write of every live section of a vault: what its next checkpoint covers (`PROTOCOL.md`
     * §7.5).
     *
     * @param vaultId The vault.
     * @return The leaves, in no order.
     */
    fun liveWrites(vaultId: VaultId): List<CheckpointLeaf> =
        SectionsTable
            .select(SectionsTable.nodeId, SectionsTable.sectionName, SectionsTable.dataVersion, SectionsTable.writeHash)
            .where { (SectionsTable.vaultId eq vaultId.value) and (SectionsTable.deleted eq false) }
            .map {
                CheckpointLeaf(
                    nodeId = NodeId(it[SectionsTable.nodeId]),
                    sectionName = SectionName(it[SectionsTable.sectionName]),
                    dataVersion = it[SectionsTable.dataVersion],
                    writeHash = it[SectionsTable.writeHash].toByteString(),
                )
            }

    /**
     * Deletes everything stored of the sections of some nodes.
     *
     * @param vaultId Their vault.
     * @param nodeIds The nodes.
     */
    fun deleteNodes(vaultId: VaultId, nodeIds: Collection<NodeId>) {
        nodeIds.forChunks { chunk ->
            SectionsTable.deleteWhere { (SectionsTable.vaultId eq vaultId.value) and (SectionsTable.nodeId inList chunk.map(NodeId::value)) }
        }
    }

    /** One of these sections. */
    private fun among(sections: List<SectionRef>): Op<Boolean> =
        Triple(SectionsTable.vaultId, SectionsTable.nodeId, SectionsTable.sectionName) inList
            sections.map { Triple(it.vaultId.value, it.nodeId.value, it.sectionName.value) }
}
