package dev.voir.cloak.server.changes

import dev.voir.cloak.server.node.persistence.NodeRepository
import dev.voir.cloak.server.protocol.Merkle
import dev.voir.cloak.server.section.persistence.SectionRepository
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.domain.LogEntryInput
import dev.voir.cloak.server.vault.persistence.CheckpointRepository
import dev.voir.cloak.server.vault.persistence.EnvelopeRepository
import dev.voir.cloak.server.vault.persistence.LogRepository
import dev.voir.cloak.server.vault.persistence.MemberRepository
import dev.voir.cloak.server.vault.persistence.VaultKeyRepository
import dev.voir.cloak.server.vault.persistence.VaultRepository

/** Writes what a request made of a vault. */
internal object VaultWriter {
    /**
     * Writes everything pending. A row is written before what names it: keys before envelopes and
     * sections, members before their envelopes, and whoever stops being a member before whoever is added.
     *
     * @param work The vault.
     */
    fun write(work: VaultWork) {
        val pending = work.pending
        VaultRepository.save(listOf(work.currentRow()))
        VaultKeyRepository.insert(pending.keys)
        LogRepository.insert(pending.entries)
        MemberRepository.delete(pending.removedMembers.map { work.id to it })
        MemberRepository.save(pending.members.values)
        EnvelopeRepository.insert(pending.envelopes)
        SectionRepository.deleteNodes(work.id, pending.endedNodes.map { it.nodeId })
        SectionRepository.save(pending.sectionWrites.values)
        NodeRepository.insert(work.id, pending.endedNodes)
        pending.checkpoint?.let { store(work, pending.entries.last().entry.input, it) }
        if (work.state.deleted) VaultRepository.clearContents(listOf(work.id))
    }

    /** Stores a checkpoint and reads it back: from now on readers judge writes by it. */
    private fun store(work: VaultWork, entry: LogEntryInput, leaves: List<CheckpointLeaf>) {
        CheckpointRepository.store(work.id, entry.seq, leaves)
        val stored = CheckpointRepository.leaves(work.id, entry.seq)
        check(stored.size == leaves.size && Merkle.root(stored) == entry.checkpoint) { "The stored checkpoint does not read back as signed" }
    }
}
