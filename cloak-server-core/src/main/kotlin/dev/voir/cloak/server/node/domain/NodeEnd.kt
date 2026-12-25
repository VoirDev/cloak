package dev.voir.cloak.server.node.domain

import kotlin.time.Instant

/**
 * How a node ended in its vault, for good (`PROTOCOL.md` §8.5).
 *
 * @property nodeId The node.
 * @property changeSeq The vault's change number of the end.
 * @property deletion The signed deletion; `null` when the host removed the node, which nobody signed.
 * @property endedAt When the server ended it.
 */
public data class NodeEnd(
    /** The node. */
    public val nodeId: NodeId,
    /** The vault's change number of the end. */
    public val changeSeq: Long,
    /** The signed deletion; `null` when the host removed the node. */
    public val deletion: NodeDeletion?,
    /** When the server ended it. */
    public val endedAt: Instant,
)
