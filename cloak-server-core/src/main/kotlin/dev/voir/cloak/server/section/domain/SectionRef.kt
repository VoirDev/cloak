package dev.voir.cloak.server.section.domain

import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.vault.domain.VaultId

/**
 * Identifies a section: its vault, node and name. The same node and name in two vaults are two
 * sections.
 *
 * @property vaultId Vault the section lives in.
 * @property nodeId Node of the section.
 * @property sectionName Section name.
 */
public data class SectionRef(
    /** Vault the section lives in. */
    public val vaultId: VaultId,
    /** Node of the section. */
    public val nodeId: NodeId,
    /** Section name. */
    public val sectionName: SectionName,
)
