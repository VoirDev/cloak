package dev.voir.cloak.server.node.domain

import kotlin.uuid.Uuid

/**
 * Identifier of a node, a record made of sections (`PROTOCOL.md` §8.1). The client chooses it; it is
 * unique only within its vault, so a node is named by its [NodeAddress].
 */
@JvmInline
public value class NodeId(
    /** The UUID the client chose. */
    public val value: Uuid,
)
