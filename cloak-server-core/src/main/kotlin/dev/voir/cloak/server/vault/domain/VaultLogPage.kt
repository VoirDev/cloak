package dev.voir.cloak.server.vault.domain

/**
 * Consecutive entries of a vault's log.
 *
 * @property items The entries, oldest first.
 * @property headSeq The log's last `seq` as the caller may read it; read on while the last item is before it.
 */
public data class VaultLogPage(
    /** The entries, oldest first. */
    public val items: List<LogEntry>,
    /** The log's last `seq` as the caller may read it. */
    public val headSeq: Long,
)
