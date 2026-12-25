package dev.voir.cloak.server.changes

import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.section.persistence.StoredSection

/**
 * One node of a locked vault while a request changes it. A node exists while it has a live section
 * (`PROTOCOL.md` §8.3).
 *
 * @property id The node.
 * @param sections The stored sections the request needs: those it writes, and every live one of a node it
 *   deletes.
 * @property live How many live sections it has now.
 * @property stored How many sections it stores now, deletions included.
 * @property ended Whether it ended, before or by this request.
 */
internal class NodeWork(
    val id: NodeId,
    sections: Collection<StoredSection> = emptyList(),
    var live: Int = 0,
    var stored: Int = 0,
    var ended: Boolean = false,
) {
    /** Whether it existed when the request began. */
    val existedBefore: Boolean = live > 0

    /** The loaded sections as they are now. */
    private val sections = sections.associateByTo(HashMap()) { it.ref.sectionName }

    /**
     * A loaded section as it is now.
     *
     * @param name Its name.
     * @return It, or `null` when it was never written.
     */
    fun section(name: SectionName): StoredSection? = sections[name]

    /** The live sections, by ascending bytes of their names: a name is ASCII, so its characters sort as they do. */
    fun liveSections(): List<StoredSection> = sections.values.filterNot { it.deleted }.sortedBy { it.ref.sectionName.value }

    /**
     * Puts a write in place of its section's previous one.
     *
     * @param section The section as the write leaves it.
     */
    fun put(section: StoredSection) {
        val before = sections.put(section.ref.sectionName, section)
        if (before == null) stored++
        if (before?.deleted == false) live--
        if (!section.deleted) live++
    }

    /** Ends the node: nothing of its sections stays. */
    fun end() {
        sections.clear()
        live = 0
        stored = 0
        ended = true
    }
}
