package dev.voir.cloak.server.access

import dev.voir.cloak.server.access.persistence.NodeAccessRepository
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.persistence.CloakContext
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import java.util.UUID
import kotlin.uuid.toKotlinUuid

/**
 * Access checks for the host's own endpoints, so a host can tie its plaintext data to Cloak and let the
 * same people reach it. They count only vaults the user accepted that no owner deleted. They answer `null`
 * or nothing instead of throwing, and never tell whether a vault exists. None is served over HTTP.
 *
 * **Name a node by its vault and its id, both from your own row.** An id is unique only within its vault:
 * anyone can create a node with the same id in a vault of their own.
 *
 * **Who can read what is private.** It tells who shares with whom: use an answer for the user it is about,
 * and never show one user what another can read.
 */
public class AccessOperations internal constructor(
    /** Runs each check in its transaction. */
    private val context: CloakContext,
) {
    /**
     * Returns a user's role in a vault.
     *
     * @param hostUserId The host's id of the user, as its authentication gives it.
     * @param vaultId The vault.
     * @return The role, or `null` when they have none there.
     * @throws IllegalArgumentException when [hostUserId] is no valid host user id.
     */
    public fun role(hostUserId: String, vaultId: UUID): Role? {
        val userId = HostUserId.of(hostUserId).userId
        return context.unrecorded { NodeAccessRepository.role(userId, VaultId(vaultId.toKotlinUuid())) }
    }

    /**
     * Tells whether a user can read a node.
     *
     * @param hostUserId The host's id of the user.
     * @param node The node.
     * @return Their role in its vault, or `null` when they cannot read it or it ended.
     * @throws IllegalArgumentException when [hostUserId] is no valid host user id.
     */
    public fun canRead(hostUserId: String, node: NodeAddress): Role? {
        val userId = HostUserId.of(hostUserId).userId
        return context.unrecorded { NodeAccessRepository.role(userId, node) }
    }

    /**
     * Lists the nodes a user can read, by vault and node.
     *
     * @param hostUserId The host's id of the user.
     * @param after The last node of the page before; `null` for the first page.
     * @param limit Most nodes, 1 to [PageRequest.MAX_INDEX_LIMIT].
     * @return One page, empty past the last one.
     * @throws IllegalArgumentException when [hostUserId] is no valid host user id or [limit] is out of range.
     */
    @JvmOverloads
    public fun readableNodes(hostUserId: String, after: NodeAddress? = null, limit: Int = PageRequest.MAX_INDEX_LIMIT): List<ReadableNode> {
        require(limit in 1..PageRequest.MAX_INDEX_LIMIT) { "limit must be 1 to ${PageRequest.MAX_INDEX_LIMIT}" }
        val userId = HostUserId.of(hostUserId).userId
        return context.unrecorded { NodeAccessRepository.nodes(userId, after, limit) }
    }
}
