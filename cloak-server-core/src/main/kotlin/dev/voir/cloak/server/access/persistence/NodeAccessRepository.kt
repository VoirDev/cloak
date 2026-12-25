package dev.voir.cloak.server.access.persistence

import dev.voir.cloak.server.access.ReadableNode
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.IdentitiesTable
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.section.persistence.SectionsTable
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.persistence.VaultMembersTable
import dev.voir.cloak.server.vault.persistence.VaultsTable
import org.jetbrains.exposed.v1.core.JoinType
import org.jetbrains.exposed.v1.core.Op
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.greater
import org.jetbrains.exposed.v1.core.isNotNull
import org.jetbrains.exposed.v1.core.isNull
import org.jetbrains.exposed.v1.core.or
import org.jetbrains.exposed.v1.jdbc.andWhere
import org.jetbrains.exposed.v1.jdbc.select

/**
 * What the host may show a user: live nodes in vaults they accepted that are not deleted, and nothing for
 * a deleted user. Every function runs in the caller's transaction.
 */
internal object NodeAccessRepository {
    /** The vaults with the accounts and memberships of their members. */
    private val accepted = VaultMembersTable
        .join(VaultsTable, JoinType.INNER, VaultMembersTable.vaultId, VaultsTable.id)
        .join(IdentitiesTable, JoinType.INNER, VaultMembersTable.userId, IdentitiesTable.userId)

    /**
     * A user's role in a vault they accepted.
     *
     * @param userId The user.
     * @param vaultId The vault.
     * @return The role, or `null` without one.
     */
    fun role(userId: UserId, vaultId: VaultId): Role? =
        accepted.select(VaultMembersTable.role)
            .where { acceptedBy(userId) and (VaultMembersTable.vaultId eq vaultId.value) }
            .singleOrNull()
            ?.let { Role.fromCode(it[VaultMembersTable.role]) }

    /**
     * A user's role in the vault of a live node.
     *
     * @param userId The user.
     * @param address The node.
     * @return The role, or `null` when they cannot read it.
     */
    fun role(userId: UserId, address: NodeAddress): Role? =
        accepted.join(SectionsTable, JoinType.INNER, VaultMembersTable.vaultId, SectionsTable.vaultId)
            .select(VaultMembersTable.role)
            .where {
                acceptedBy(userId) and (SectionsTable.vaultId eq address.vaultId.value) and
                    (SectionsTable.nodeId eq address.nodeId.value) and (SectionsTable.deleted eq false)
            }
            .limit(1)
            .singleOrNull()
            ?.let { Role.fromCode(it[VaultMembersTable.role]) }

    /**
     * A page of the nodes a user can read, by vault and node.
     *
     * @param userId The user.
     * @param after The last node of the page before; `null` for the first.
     * @param limit Most nodes.
     * @return The nodes.
     */
    fun nodes(userId: UserId, after: NodeAddress?, limit: Int): List<ReadableNode> {
        val query = accepted.join(SectionsTable, JoinType.INNER, VaultMembersTable.vaultId, SectionsTable.vaultId)
            .select(SectionsTable.vaultId, SectionsTable.nodeId, VaultMembersTable.role)
            .withDistinct()
            .where { acceptedBy(userId) and (SectionsTable.deleted eq false) }
        if (after != null) query.andWhere { past(after) }
        return query.orderBy(SectionsTable.vaultId to SortOrder.ASC, SectionsTable.nodeId to SortOrder.ASC)
            .limit(limit)
            .map {
                val address = NodeAddress(VaultId(it[SectionsTable.vaultId]), NodeId(it[SectionsTable.nodeId]))
                ReadableNode(address, Role.fromCode(it[VaultMembersTable.role]))
            }
    }

    /** Whether a row is of a living user's accepted membership in a vault that is not deleted. */
    private fun acceptedBy(userId: UserId): Op<Boolean> =
        (VaultMembersTable.userId eq userId.value) and VaultMembersTable.acceptanceLogSeq.isNotNull() and
            VaultsTable.deletedAt.isNull() and IdentitiesTable.deletedAt.isNull()

    /** Whether a section's node follows an address. */
    private fun past(after: NodeAddress): Op<Boolean> =
        (SectionsTable.vaultId greater after.vaultId.value) or
            ((SectionsTable.vaultId eq after.vaultId.value) and (SectionsTable.nodeId greater after.nodeId.value))
}
