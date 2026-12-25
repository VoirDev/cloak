package dev.voir.cloak.server.section.domain

import dev.voir.cloak.server.node.domain.NodeEnd

/**
 * The latest headers of the sections asked for.
 *
 * @property items The headers found, in request order.
 * @property missing The others, in request order: never written, or gone with their node.
 * @property ended The end of each node asked about that ended in the vault, once.
 */
public data class SectionHeadersBatch(
    /** The headers found, in request order. */
    public val items: List<SectionHeader>,
    /** The others, in request order: never written, or gone with their node. */
    public val missing: List<SectionRef>,
    /** The end of each node asked about that ended in the vault, once. */
    public val ended: List<NodeEnd>,
)
