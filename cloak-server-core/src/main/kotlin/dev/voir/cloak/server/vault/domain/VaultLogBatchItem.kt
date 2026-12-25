package dev.voir.cloak.server.vault.domain

/**
 * The answer for one vault of a batch read.
 *
 * @property vaultId The vault asked for.
 * @property vault The vault as the caller sees it; `null` when they cannot see it.
 * @property log Its next log entries; `null` with [vault].
 */
public data class VaultLogBatchItem(
    /** The vault asked for. */
    public val vaultId: VaultId,
    /** The vault as the caller sees it. */
    public val vault: Vault?,
    /** Its next log entries. */
    public val log: VaultLogPage?,
)
