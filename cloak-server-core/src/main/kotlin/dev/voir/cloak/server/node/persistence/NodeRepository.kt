package dev.voir.cloak.server.node.persistence

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeDeletion
import dev.voir.cloak.server.node.domain.NodeEnd
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.persistence.inChunks
import dev.voir.cloak.server.persistence.toByteString
import dev.voir.cloak.server.vault.domain.VaultId
import org.jetbrains.exposed.v1.core.ResultRow
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.greater
import org.jetbrains.exposed.v1.core.inList
import org.jetbrains.exposed.v1.jdbc.batchInsert
import org.jetbrains.exposed.v1.jdbc.selectAll

/**
 * Reads and writes `node_ends`. A node that did not end is known only by its sections. Every function
 * runs in the caller's transaction.
 */
internal object NodeRepository {
    /**
     * How some nodes of a vault ended.
     *
     * @param vaultId The vault.
     * @param nodeIds The nodes.
     * @return The ends of those that did, by node.
     */
    fun ends(vaultId: VaultId, nodeIds: Collection<NodeId>): Map<NodeId, NodeEnd> =
        nodeIds.inChunks { chunk ->
            NodeEndsTable.selectAll()
                .where { (NodeEndsTable.vaultId eq vaultId.value) and (NodeEndsTable.nodeId inList chunk.map(NodeId::value)) }
                .map { it.toEnd() }
        }.associateBy(NodeEnd::nodeId)

    /**
     * The ends of a vault in change order.
     *
     * @param vaultId The vault.
     * @param afterChange Only ends with a higher change number.
     * @param limit Most ends.
     * @return The ends.
     */
    fun endsByChange(vaultId: VaultId, afterChange: Long, limit: Int): List<NodeEnd> =
        NodeEndsTable.selectAll()
            .where { (NodeEndsTable.vaultId eq vaultId.value) and (NodeEndsTable.changeSeq greater afterChange) }
            .orderBy(NodeEndsTable.changeSeq to SortOrder.ASC)
            .limit(limit)
            .map { it.toEnd() }

    /**
     * Stores the ends of nodes of a vault.
     *
     * @param vaultId The vault.
     * @param ends The ends.
     */
    fun insert(vaultId: VaultId, ends: Collection<NodeEnd>) {
        NodeEndsTable.batchInsert(ends, shouldReturnGeneratedValues = false) { end ->
            this[NodeEndsTable.vaultId] = vaultId.value
            this[NodeEndsTable.nodeId] = end.nodeId.value
            this[NodeEndsTable.changeSeq] = end.changeSeq
            this[NodeEndsTable.logSeq] = end.deletion?.logSeq
            this[NodeEndsTable.logHeadHash] = end.deletion?.logHeadHash?.toByteArray()
            this[NodeEndsTable.sectionsDigest] = end.deletion?.sectionsDigest?.toByteArray()
            this[NodeEndsTable.writerUserId] = end.deletion?.writerUserId?.value
            this[NodeEndsTable.writerKeyVersion] = end.deletion?.writerKeyVersion
            this[NodeEndsTable.signature] = end.deletion?.signature?.toByteArray()
            this[NodeEndsTable.endedAt] = end.endedAt
        }
    }

    /** Reads an end. */
    private fun ResultRow.toEnd(): NodeEnd =
        NodeEnd(
            nodeId = NodeId(this[NodeEndsTable.nodeId]),
            changeSeq = this[NodeEndsTable.changeSeq],
            deletion = this[NodeEndsTable.logSeq]?.let { logSeq ->
                NodeDeletion(
                    logSeq = logSeq,
                    logHeadHash = checkNotNull(this[NodeEndsTable.logHeadHash]).toByteString(),
                    sectionsDigest = checkNotNull(this[NodeEndsTable.sectionsDigest]).toByteString(),
                    writerUserId = UserId(checkNotNull(this[NodeEndsTable.writerUserId])),
                    writerKeyVersion = checkNotNull(this[NodeEndsTable.writerKeyVersion]),
                    signature = checkNotNull(this[NodeEndsTable.signature]).toByteString(),
                )
            },
            endedAt = this[NodeEndsTable.endedAt],
        )
}
