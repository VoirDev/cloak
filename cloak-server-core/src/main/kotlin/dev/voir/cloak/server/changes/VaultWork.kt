package dev.voir.cloak.server.changes

import dev.voir.cloak.server.changes.domain.ChangedVault
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeDeletion
import dev.voir.cloak.server.node.domain.NodeEnd
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.protocol.log.LogState
import dev.voir.cloak.server.section.domain.SectionWrite
import dev.voir.cloak.server.section.persistence.StoredSection
import dev.voir.cloak.server.vault.domain.LogEntry
import dev.voir.cloak.server.vault.domain.ReceivedEnvelope
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.persistence.EnvelopeRepository
import dev.voir.cloak.server.vault.persistence.LogRepository
import dev.voir.cloak.server.vault.persistence.MemberRow
import dev.voir.cloak.server.vault.persistence.VaultRow
import kotlin.time.Instant

/**
 * One locked vault while a request changes it: its state in memory, which each change sees as the ones
 * before it leave it, and what is to be written. [VaultWriter] writes it.
 *
 * @property row The stored vault; its log head and key version follow [state] only in [currentRow].
 * @property state The state of its log.
 * @param members The members the request needs.
 * @property memberCount All its members, also those not loaded.
 * @param nodes The nodes the request names, as far as anything is stored of them.
 */
internal class VaultWork(
    var row: VaultRow,
    val state: LogState,
    members: Collection<MemberRow> = emptyList(),
    var memberCount: Int = 0,
    nodes: Collection<NodeWork> = emptyList(),
) {
    /** The vault. */
    val id: VaultId = row.id

    /** The loaded members as they are now. */
    private val currentMembers = members.associateByTo(HashMap(), MemberRow::userId)

    /** The named nodes as they are now. */
    private val nodes = nodes.associateByTo(HashMap(), NodeWork::id)

    /** What is to be written. */
    val pending: PendingWrites = PendingWrites()

    /** The loaded members by user. */
    val members: Map<UserId, MemberRow> get() = currentMembers

    /**
     * The membership of a user the vault answers: it is not deleted, and their invitation has not ended.
     *
     * @param userId The user.
     * @param keyVersion Their current key version.
     * @return The membership.
     * @throws CloakException `not_found` otherwise.
     */
    fun visibleTo(userId: UserId, keyVersion: Int): MemberRow =
        currentMembers[userId]?.takeUnless { state.deleted || it.invitationEnded(keyVersion) } ?: throw CloakException.notFound("vault")

    /**
     * Notes an entry the log took.
     *
     * @param entry The entry.
     * @param checkpointSize Leaves of its checkpoint; `null` without one.
     */
    fun appended(entry: LogEntry, checkpointSize: Int? = null) {
        pending.entries += LogRepository.NewEntry(entry, checkpointSize)
    }

    /**
     * Adds a member, or changes one.
     *
     * @param member The membership.
     */
    fun putMember(member: MemberRow) {
        if (currentMembers.put(member.userId, member) == null) memberCount++
        pending.members[member.userId] = member
    }

    /**
     * Brings the loaded members to what the log says now: ends the memberships it ended, and gives the
     * others their role, keys and date. Whoever it added is put by the change that added them.
     */
    fun followLog() {
        for (member in currentMembers.values.filter { it.userId !in state.members }) {
            currentMembers -= member.userId
            memberCount--
            pending.members -= member.userId
            pending.envelopes.removeAll { it.userId == member.userId }
            pending.removedMembers += member.userId
        }
        for (member in currentMembers.values.filter { state.members[it.userId] != it.membership }) {
            putMember(member.copy(membership = state.members.getValue(member.userId)))
        }
    }

    /**
     * Gives a member an envelope.
     *
     * @param userId The recipient.
     * @param keyVersion The vault key version it holds.
     * @param envelope The sealed key.
     */
    fun putEnvelope(userId: UserId, keyVersion: Int, envelope: ReceivedEnvelope) {
        pending.envelopes += EnvelopeRepository.NewEnvelope(id, userId, keyVersion, envelope)
    }

    /**
     * A node as it is now.
     *
     * @param nodeId A node the request names.
     * @return It; with nothing stored when the id was never used.
     */
    fun node(nodeId: NodeId): NodeWork = nodes.getOrPut(nodeId) { NodeWork(nodeId) }

    /**
     * Puts a write in place of its section's previous one.
     *
     * @param write The write, with the vault's next change number.
     */
    fun putWrite(write: SectionWrite) {
        val header = write.header
        counting(node(header.section.nodeId), endedNodes = 0) {
            it.put(StoredSection(header.section, header.dataVersion, header.writeHash, header.deleted, header.logSeq))
        }
        row = row.copy(changeSeq = header.changeSeq)
        pending.sectionWrites[header.section] = write
    }

    /**
     * Ends a node for good, with the vault's next change number.
     *
     * @param nodeId A node that exists.
     * @param deletion The signed deletion; `null` when the host removes it.
     * @param at When it ends.
     */
    fun endNode(nodeId: NodeId, deletion: NodeDeletion?, at: Instant) {
        counting(node(nodeId), endedNodes = 1, NodeWork::end)
        row = row.copy(changeSeq = row.changeSeq + 1)
        pending.sectionWrites.keys.removeAll { it.nodeId == nodeId }
        pending.endedNodes += NodeEnd(nodeId, row.changeSeq, deletion, at)
    }

    /** Changes a node and brings the vault's counts along. */
    private fun counting(node: NodeWork, endedNodes: Int, change: (NodeWork) -> Unit) {
        val (live, stored) = node.live to node.stored
        change(node)
        row = row.copy(
            liveSections = row.liveSections + node.live - live,
            storedEntries = row.storedEntries + node.stored - stored + endedNodes,
        )
    }

    /** The vault's row as it is to be stored. */
    fun currentRow(): VaultRow = row.copy(keyVersion = state.keyVersion, logSeq = state.seq, logHeadHash = checkNotNull(state.headHash))

    /** The vault as the request leaves it. */
    fun result(): ChangedVault = ChangedVault(id, state.seq, checkNotNull(state.headHash), row.changeSeq)
}
