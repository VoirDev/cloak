package dev.voir.cloak.server.node.domain

import dev.voir.cloak.server.section.domain.SectionWrite

/**
 * One page of a node's sections.
 *
 * @property address The node.
 * @property sections Latest writes by section name, deletions included; empty once the node ended.
 * @property end How the node ended; `null` while it exists.
 * @property nextCursor Cursor of the next page; `null` on the last.
 */
public data class NodeSections(
    /** The node. */
    public val address: NodeAddress,
    /** Latest writes by section name. */
    public val sections: List<SectionWrite>,
    /** How the node ended. */
    public val end: NodeEnd?,
    /** Cursor of the next page; `null` on the last. */
    public val nextCursor: String?,
)
