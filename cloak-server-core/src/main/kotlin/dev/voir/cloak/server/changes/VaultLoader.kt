package dev.voir.cloak.server.changes

import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.node.persistence.NodeRepository
import dev.voir.cloak.server.protocol.log.LogState
import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.section.persistence.SectionRepository
import dev.voir.cloak.server.section.persistence.StoredSection
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.persistence.LogRepository
import dev.voir.cloak.server.vault.persistence.MemberRepository
import dev.voir.cloak.server.vault.persistence.MemberRow
import dev.voir.cloak.server.vault.persistence.VaultRow

/**
 * Reads what a request needs of a vault it locked, each kind of row in one query, so the number of
 * queries does not grow with the number of changes.
 */
internal object VaultLoader {
    /**
     * Reads a vault for its changes.
     *
     * @param row The locked vault.
     * @param caller The user making the request.
     * @param changes What the request changes in it.
     * @return The vault, ready to be changed.
     */
    fun load(row: VaultRow, caller: UserId, changes: List<CloakChange>): VaultWork {
        val adding = changes.filterIsInstance<CloakChange.AddMember>().mapNotNull { it.subject }
        val replacing = if (changes.any { it.appends(LogEntryKind.MEMBER_KEYS_REPLACED) }) listOf(caller) else emptyList()
        val committed = LogRepository.newestCommittedVersions(row.id, (adding + replacing).distinct())
        val members = members(row.id, caller, changes)
        val state = LogState(
            vaultId = row.id,
            vaultKind = row.kind,
            seq = row.logSeq,
            headHash = row.logHeadHash,
            keyVersion = row.keyVersion,
            members = members.associate { it.userId to it.membership },
            deleted = row.isDeleted,
            committedBefore = committed::get,
        )
        return VaultWork(
            row = row,
            state = state,
            members = members,
            memberCount = if (adding.isEmpty()) members.size else MemberRepository.count(row.id),
            nodes = nodes(row.id, changes),
        )
    }

    /** The members a request needs: all for a rotation, else the caller and whom it names. */
    private fun members(vaultId: VaultId, caller: UserId, changes: List<CloakChange>): List<MemberRow> =
        if (changes.any { it is CloakChange.RotateVault }) {
            MemberRepository.all(listOf(vaultId))
        } else {
            MemberRepository.find((changes.mapNotNull { it.subject } + caller).distinct().map { vaultId to it })
        }

    /** The nodes the changes name. */
    private fun nodes(vaultId: VaultId, changes: List<CloakChange>): List<NodeWork> {
        val written = changes.filterIsInstance<CloakChange.WriteSection>().map { SectionRef(vaultId, it.input.nodeId, it.input.sectionName) }
        val deleted = changes.filterIsInstance<CloakChange.DeleteNode>().map { it.nodeId }
        val sections = SectionRepository.stored(written.distinct()) + SectionRepository.liveOf(vaultId, deleted.distinct())
        return nodes(vaultId, (written.map { it.nodeId } + deleted).distinct(), sections)
    }

    /**
     * Reads nodes of a locked vault.
     *
     * @param vaultId The vault.
     * @param nodeIds The nodes.
     * @param sections Sections of theirs the caller needs.
     * @return Each of them.
     */
    fun nodes(vaultId: VaultId, nodeIds: Collection<NodeId>, sections: Collection<StoredSection> = emptyList()): List<NodeWork> {
        val counts = SectionRepository.counts(vaultId, nodeIds)
        val ended = NodeRepository.ends(vaultId, nodeIds).keys
        val byNode = sections.groupBy { it.ref.nodeId }
        return nodeIds.map { id ->
            NodeWork(id, byNode[id].orEmpty(), live = counts[id]?.live ?: 0, stored = counts[id]?.stored ?: 0, ended = id in ended)
        }
    }
}
