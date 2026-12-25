package dev.voir.cloak.server.section.persistence

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.persistence.inChunks
import dev.voir.cloak.server.persistence.toByteString
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.section.domain.SectionHeader
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.section.domain.SectionWrite
import dev.voir.cloak.server.vault.domain.VaultId
import org.jetbrains.exposed.v1.core.Coalesce
import org.jetbrains.exposed.v1.core.CustomFunction
import org.jetbrains.exposed.v1.core.Expression
import org.jetbrains.exposed.v1.core.JoinType
import org.jetbrains.exposed.v1.core.LongColumnType
import org.jetbrains.exposed.v1.core.Op
import org.jetbrains.exposed.v1.core.ResultRow
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.Sum
import org.jetbrains.exposed.v1.core.WindowFrameBound
import org.jetbrains.exposed.v1.core.alias
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.greater
import org.jetbrains.exposed.v1.core.inList
import org.jetbrains.exposed.v1.core.lessEq
import org.jetbrains.exposed.v1.core.longLiteral
import org.jetbrains.exposed.v1.core.rowNumber
import org.jetbrains.exposed.v1.jdbc.select

/** Reads stored writes as members get them. Every function runs in the caller's transaction. */
internal object SectionReads {
    /** Ciphertext bytes of a row, 0 for a deletion; PostgreSQL reads a stored value's size without the value. */
    private val CIPHERTEXT_BYTES: Expression<Long> =
        Coalesce(CustomFunction<Long?>("octet_length", LongColumnType(), SectionsTable.ciphertext), longLiteral(0))

    /**
     * A page of a vault's latest writes in change order.
     *
     * @param vaultId The vault.
     * @param afterChange Only writes with a higher change number.
     * @param limit Most writes.
     * @return Those that fit a page.
     */
    fun pageByChange(vaultId: VaultId, afterChange: Long, limit: Int): BudgetedWrites =
        budgeted(
            where = (SectionsTable.vaultId eq vaultId.value) and (SectionsTable.changeSeq greater afterChange),
            order = listOf(SectionsTable.changeSeq to SortOrder.ASC),
            limit = limit,
        )

    /**
     * Like [pageByChange], without ciphertext.
     *
     * @param vaultId The vault.
     * @param afterChange Only writes with a higher change number.
     * @param limit Most headers.
     * @return The headers, in change order.
     */
    fun headersByChange(vaultId: VaultId, afterChange: Long, limit: Int): List<SectionHeader> =
        SectionsTable.select(SectionsTable.columns - SectionsTable.ciphertext)
            .where {
                (SectionsTable.vaultId eq vaultId.value) and (SectionsTable.changeSeq greater afterChange)
            }
            .orderBy(SectionsTable.changeSeq to SortOrder.ASC)
            .limit(limit)
            .map { it.toHeader() }

    /**
     * The latest headers of some sections.
     *
     * @param sections The sections, at most a batch.
     * @return Those there are to read, by section.
     */
    fun headers(sections: Collection<SectionRef>): Map<SectionRef, SectionHeader> =
        sections.inChunks { chunk ->
            SectionsTable.select(SectionsTable.columns - SectionsTable.ciphertext)
                .where {
                    Triple(SectionsTable.vaultId, SectionsTable.nodeId, SectionsTable.sectionName) inList
                        chunk.map { Triple(it.vaultId.value, it.nodeId.value, it.sectionName.value) }
                }
                .map { it.toHeader() }
        }.associateBy(SectionHeader::section)

    /**
     * A page of a node's sections by name, deletions included.
     *
     * @param node The node.
     * @param after The last section of the page before; `null` for the first page.
     * @param limit Most sections.
     * @return Those that fit a page.
     */
    fun ofNode(node: NodeAddress, after: SectionName?, limit: Int): BudgetedWrites =
        budgeted(
            where = (SectionsTable.vaultId eq node.vaultId.value) and (SectionsTable.nodeId eq node.nodeId.value) and
                (if (after == null) Op.TRUE else SectionsTable.sectionName greater after.value),
            order = listOf(SectionsTable.sectionName to SortOrder.ASC),
            limit = limit,
        )

    /**
     * Reads latest writes with their ciphertext in [order], as many whole sections as fit in
     * [limit] and [Limits.MAX_PAGE_BYTES] of ciphertext, in one statement.
     *
     * A subquery numbers the matching sections and sums their ciphertext sizes up to each, without
     * the ciphertext: `octet_length` reads a stored value's size, not the value. Only the sections
     * within both bounds are joined back for their whole rows, so the statement never loads more
     * ciphertext than one page's budget. The first section always fits, since a section is at
     * most [BlobRules.MAX_CIPHERTEXT_BYTES], which the budget holds. The subquery reads one section
     * past [limit], so the result tells whether the read is complete.
     *
     * @param where Which sections.
     * @param order Their order, ending in a unique key.
     * @param limit Most sections to return.
     * @return The writes that fit, and the first matching section left out.
     */
    private fun budgeted(where: Op<Boolean>, order: List<Pair<Expression<*>, SortOrder>>, limit: Int): BudgetedWrites {
        val sorted = order.toTypedArray()
        val position = rowNumber().over().orderBy(*sorted).alias("position")
        val bytesThrough = Sum(CIPHERTEXT_BYTES, LongColumnType()).over().orderBy(*sorted)
            .rows(WindowFrameBound.unboundedPreceding(), WindowFrameBound.currentRow())
            .alias("bytes_through")
        val planned = SectionsTable
            .select(SectionsTable.vaultId, SectionsTable.nodeId, SectionsTable.sectionName, position, bytesThrough)
            .where(where)
            .orderBy(*sorted)
            .limit(limit + 1)
            .alias("planned")
        val plannedVault = planned[SectionsTable.vaultId]
        val plannedNode = planned[SectionsTable.nodeId]
        val plannedName = planned[SectionsTable.sectionName]
        val rows = planned
            .join(
                SectionsTable,
                JoinType.LEFT,
                additionalConstraint = {
                    (SectionsTable.vaultId eq plannedVault) and (SectionsTable.nodeId eq plannedNode) and
                        (SectionsTable.sectionName eq plannedName) and (planned[position] lessEq limit.toLong()) and
                        (planned[bytesThrough] lessEq Limits.MAX_PAGE_BYTES.toLong())
                },
            )
            .select(listOf(plannedVault, plannedNode, plannedName) + SectionsTable.columns)
            .orderBy(planned[position] to SortOrder.ASC)
            .toList()
        // Both bounds only grow along the order, so the rows that fit come first.
        val fitting = rows.takeWhile { it.getOrNull(SectionsTable.writeHash) != null }
        val next = rows.getOrNull(fitting.size)?.let {
            SectionRef(VaultId(it[plannedVault]), NodeId(it[plannedNode]), SectionName(it[plannedName]))
        }
        check(next == null || fitting.isNotEmpty()) { "A page holds at least one section" }
        return BudgetedWrites(fitting.map { it.toWrite() }, next)
    }

    /** Maps a row read without its ciphertext. */
    private fun ResultRow.toHeader(): SectionHeader =
        SectionHeader(
            section = SectionsTable.refOf(this),
            vaultKeyVersion = this[SectionsTable.vaultKeyVersion],
            dataVersion = this[SectionsTable.dataVersion],
            deleted = this[SectionsTable.deleted],
            logSeq = this[SectionsTable.logSeq],
            logHeadHash = this[SectionsTable.logHeadHash].toByteString(),
            previousWriteHash = this[SectionsTable.previousWriteHash]?.toByteString(),
            writerUserId = UserId(this[SectionsTable.writerUserId]),
            writerKeyVersion = this[SectionsTable.writerKeyVersion],
            ciphertextHash = this[SectionsTable.ciphertextHash]?.toByteString(),
            signature = this[SectionsTable.signature].toByteString(),
            writeHash = this[SectionsTable.writeHash].toByteString(),
            changeSeq = this[SectionsTable.changeSeq],
            writtenAt = this[SectionsTable.writtenAt],
        )

    /** One write. */
    private fun ResultRow.toWrite(): SectionWrite = SectionWrite(toHeader(), this[SectionsTable.ciphertext]?.toByteString())
}
