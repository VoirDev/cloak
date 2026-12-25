package dev.voir.cloak.server.access

import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.vault.domain.Role

/**
 * A node a user can read.
 *
 * @property address Where it is.
 * @property role The user's role in its vault.
 */
public data class ReadableNode(
    /** Where it is. */
    public val address: NodeAddress,
    /** The user's role in its vault. */
    public val role: Role,
)
