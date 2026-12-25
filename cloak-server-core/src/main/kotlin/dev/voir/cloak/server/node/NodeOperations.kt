package dev.voir.cloak.server.node

import dev.voir.cloak.server.changes.NodePurge
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeSections
import dev.voir.cloak.server.node.domain.PurgeResult
import dev.voir.cloak.server.node.persistence.NodeRepository
import dev.voir.cloak.server.paging.NodeCursor
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.persistence.CloakContext
import dev.voir.cloak.server.section.persistence.SectionReads
import dev.voir.cloak.server.vault.VaultReads

/** Reads nodes, and removes them for the host. */
public class NodeOperations internal constructor(
    /** Runs each operation in its transaction. */
    private val context: CloakContext,
) {
    /**
     * Returns one page of a node's sections by name: whole sections, at least one while any is left, up to
     * [PageRequest.MAX_LIMIT] of them and [Limits.MAX_PAGE_BYTES] of ciphertext.
     *
     * @param caller The user making the request.
     * @param node The node.
     * @param cursor `nextCursor` of the page before; `null` for the first.
     * @return The page; of a node that ended, how it did, and no sections.
     * @throws CloakException `not_found` when the vault is not visible or never held the node,
     *   `not_accepted` while the caller holds an invitation, `validation_failed` for a cursor of another
     *   node.
     */
    @JvmOverloads
    public fun get(caller: UserId, node: NodeAddress, cursor: String? = null): NodeSections = context.operation("getNode") {
        val after = NodeCursor.decode(cursor, node)
        asCaller(caller) {
            VaultReads(caller).readable(node.vaultId)
            // Read before the end, so a node that ends in between is never told to have no sections.
            val read = SectionReads.ofNode(node, after, PageRequest.MAX_LIMIT)
            val end = NodeRepository.ends(node.vaultId, listOf(node.nodeId))[node.nodeId]
            if (end == null && read.writes.isEmpty() && after == null) throw CloakException.notFound("node")
            NodeSections(
                address = node,
                sections = if (end == null) read.writes else emptyList(),
                end = end,
                nextCursor = if (end == null) read.next?.let { NodeCursor.encode(read.writes.last().header.section) } else null,
            )
        }
    }

    /**
     * Removes nodes for a host that deletes records on its own, such as at the end of a contract
     * (`PROTOCOL.md` §8.5). Members see them as removed by the service, unconfirmed. A record a user
     * deletes is deleted by their client, signed; after that this changes nothing.
     *
     * Runs in a transaction of its own: call it once the host's deletion has committed, and again on `busy`.
     *
     * @param ownerHostUserId The host's id of the user whose data ends: a node goes only where they are an
     *   admin or the owner and accepted the vault. Take it from your own data, never from a request.
     * @param addresses The nodes, at most [Limits.MAX_CHANGES_PER_REQUEST].
     * @return What came of each.
     * @throws CloakException `busy` when the vaults are in use.
     * @throws IllegalArgumentException when [ownerHostUserId] is no valid host user id, or for too many nodes.
     */
    public fun purge(ownerHostUserId: String, addresses: Collection<NodeAddress>): Map<NodeAddress, PurgeResult> {
        val owner = HostUserId.of(ownerHostUserId).userId
        val nodes = addresses.toSet()
        require(nodes.size <= Limits.MAX_CHANGES_PER_REQUEST) { "At most ${Limits.MAX_CHANGES_PER_REQUEST} nodes at once" }
        return context.operation("purgeNodes") { withoutCaller { NodePurge(owner, context.clock).purge(nodes) } }
    }
}
