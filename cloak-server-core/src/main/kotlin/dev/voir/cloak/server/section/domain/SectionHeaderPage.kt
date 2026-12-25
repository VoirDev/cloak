package dev.voir.cloak.server.section.domain

import dev.voir.cloak.server.node.domain.NodeEnd

/**
 * One page of a vault's changes without ciphertext.
 *
 * @property items Headers of the latest writes in change order.
 * @property ended Nodes that ended in this range of changes, oldest first.
 * @property throughChangeSeq Last change number the page covers; read on after it.
 * @property lastChangeSeq The vault's last change number.
 */
public data class SectionHeaderPage(
    /** Headers of the latest writes in change order. */
    public val items: List<SectionHeader>,
    /** Nodes that ended in this range of changes, oldest first. */
    public val ended: List<NodeEnd>,
    /** Last change number the page covers; read on after it. */
    public val throughChangeSeq: Long,
    /** The vault's last change number. */
    public val lastChangeSeq: Long,
)
