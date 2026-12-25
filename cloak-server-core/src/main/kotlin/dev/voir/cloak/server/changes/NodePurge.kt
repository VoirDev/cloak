package dev.voir.cloak.server.changes

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.IdentityLock
import dev.voir.cloak.server.identity.persistence.IdentityRepository
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.PurgeResult
import dev.voir.cloak.server.persistence.CloakClock
import dev.voir.cloak.server.protocol.log.LogState
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.persistence.MemberRepository
import dev.voir.cloak.server.vault.persistence.MemberRow
import dev.voir.cloak.server.vault.persistence.VaultRepository
import dev.voir.cloak.server.vault.persistence.VaultRow

/**
 * Removes nodes on the host's word, in the caller's transaction (`PROTOCOL.md` §8.5).
 *
 * @property owner Whose data ends.
 * @property clock Tells the time once the vaults are locked.
 */
internal class NodePurge(
    private val owner: UserId,
    private val clock: CloakClock,
) {
    /**
     * Removes nodes.
     *
     * @param addresses The nodes.
     * @return What came of each.
     */
    fun purge(addresses: Set<NodeAddress>): Map<NodeAddress, PurgeResult> {
        val account = IdentityRepository.account(owner, IdentityLock.SHARED)
        if (account == null) return addresses.associateWith { PurgeResult.NOT_FOUND }
        if (account.deleted) return addresses.associateWith { PurgeResult.NOT_ADMIN }
        val byVault = addresses.groupBy { it.vaultId }
        // Read without a lock first, so a vault the person does not administer is never locked.
        val administered = accepted(byVault.keys).filterValues(::administers).keys
        val rows = VaultRepository.lock(administered).filterValues { !it.isDeleted }
        val members = accepted(byVault.keys)
        val existing = VaultRepository.find(members.keys).filterValues { !it.isDeleted }.keys
        return byVault.flatMap { (vaultId, nodes) ->
            val row = rows[vaultId]
            val member = members[vaultId]
            when {
                member == null || vaultId !in existing -> nodes.map { it to PurgeResult.NOT_FOUND }
                row == null || !administers(member) -> nodes.map { it to PurgeResult.NOT_ADMIN }
                else -> purge(row, nodes).toList()
            }
        }.toMap()
    }

    /** Removes nodes of one locked vault. */
    private fun purge(row: VaultRow, addresses: List<NodeAddress>): Map<NodeAddress, PurgeResult> {
        val state = LogState(row.id, row.kind, row.logSeq, row.logHeadHash, row.keyVersion)
        val work = VaultWork(row, state, nodes = VaultLoader.nodes(row.id, addresses.map { it.nodeId }))
        val now = clock.now()
        val results = addresses.associateWith { address ->
            val node = work.node(address.nodeId)
            when {
                node.ended -> PurgeResult.ALREADY_GONE
                node.live == 0 -> PurgeResult.NOT_FOUND
                else -> PurgeResult.PURGED.also { work.endNode(address.nodeId, deletion = null, now) }
            }
        }
        if (work.pending.endedNodes.isNotEmpty()) VaultWriter.write(work)
        return results
    }

    /** The person's memberships in vaults they accepted. */
    private fun accepted(vaultIds: Collection<VaultId>): Map<VaultId, MemberRow> =
        MemberRepository.memberships(owner, vaultIds).filterValues { it.acceptance != null }

    /** Whether a member is an admin or the owner. */
    private fun administers(member: MemberRow): Boolean = member.membership.role.includes(Role.ADMIN)
}
