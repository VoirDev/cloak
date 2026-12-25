package dev.voir.cloak.server.node.domain

import dev.voir.cloak.server.vault.domain.VaultId
import java.util.UUID
import kotlin.uuid.toKotlinUuid

/**
 * Where a node is: its vault and its id there (`PROTOCOL.md` §8.1). The same id in two vaults names two
 * nodes, so an id alone names none.
 *
 * @property vaultId The vault.
 * @property nodeId The node's id in it.
 */
public data class NodeAddress(
    /** The vault. */
    public val vaultId: VaultId,
    /** The node's id in it. */
    public val nodeId: NodeId,
) {
    /** Construction for Java hosts. */
    public companion object {
        /**
         * The address of a node, for hosts written in Java.
         *
         * @param vaultId The vault.
         * @param nodeId The node's id in it.
         * @return The address.
         */
        @JvmStatic
        public fun of(vaultId: UUID, nodeId: UUID): NodeAddress = NodeAddress(VaultId(vaultId.toKotlinUuid()), NodeId(nodeId.toKotlinUuid()))
    }
}
