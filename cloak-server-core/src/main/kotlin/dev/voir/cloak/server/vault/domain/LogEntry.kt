package dev.voir.cloak.server.vault.domain

import dev.voir.cloak.server.identity.domain.UserId
import kotlinx.io.bytestring.ByteString
import kotlin.time.Instant

/**
 * A stored log entry.
 *
 * @property vaultId Vault.
 * @property input The signed fields and signature as the author sent them.
 * @property authorUserId Author.
 * @property entryHash SHA-256 of the signed message, which includes the previous entry's hash.
 * @property createdAt Instant the entry was appended.
 */
public data class LogEntry(
    /** Vault. */
    public val vaultId: VaultId,
    /** The signed fields and signature. */
    public val input: LogEntryInput,
    /** Author. */
    public val authorUserId: UserId,
    /** SHA-256 of the signed message. */
    public val entryHash: ByteString,
    /** Instant the entry was appended. */
    public val createdAt: Instant,
)
