package dev.voir.cloak.server.vault.domain

/**
 * A vault to read together with its next log entries.
 *
 * @property vaultId The vault.
 * @property afterSeq Only entries after this one; `null` from the first.
 */
public data class VaultLogQuery(
    /** The vault. */
    public val vaultId: VaultId,
    /** Only entries after this one. */
    public val afterSeq: Long?,
)
