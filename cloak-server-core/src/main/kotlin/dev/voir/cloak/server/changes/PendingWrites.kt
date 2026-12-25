package dev.voir.cloak.server.changes

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeEnd
import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.section.domain.SectionWrite
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.persistence.EnvelopeRepository
import dev.voir.cloak.server.vault.persistence.LogRepository
import dev.voir.cloak.server.vault.persistence.MemberRow
import dev.voir.cloak.server.vault.persistence.VaultKeyRepository

/** What a request made of one vault, to be written once every change held. */
internal class PendingWrites {
    /** New log entries, oldest first. */
    val entries = mutableListOf<LogRepository.NewEntry>()

    /** New key versions. */
    val keys = mutableListOf<VaultKeyRepository.NewKey>()

    /** New envelopes. */
    val envelopes = mutableListOf<EnvelopeRepository.NewEnvelope>()

    /** New and changed members, whole. */
    val members = HashMap<UserId, MemberRow>()

    /** Members whose membership ended, also when they were added again since. */
    val removedMembers = HashSet<UserId>()

    /** The latest write of each section written. */
    val sectionWrites = LinkedHashMap<SectionRef, SectionWrite>()

    /** Nodes that ended. */
    val endedNodes = mutableListOf<NodeEnd>()

    /** Leaves of the checkpoint the last entry carries, in checkpoint order; `null` without one. */
    var checkpoint: List<CheckpointLeaf>? = null

    /** Whether the request changed nothing. */
    val isEmpty: Boolean
        get() = entries.isEmpty() && members.isEmpty() && sectionWrites.isEmpty() && endedNodes.isEmpty()
}
