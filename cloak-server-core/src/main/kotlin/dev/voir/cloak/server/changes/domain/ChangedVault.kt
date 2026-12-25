package dev.voir.cloak.server.changes.domain

import dev.voir.cloak.server.vault.domain.VaultId
import kotlinx.io.bytestring.ByteString

/**
 * A vault an action changed, as it is afterwards. Unsigned: the client knows what it signed and
 * compares.
 *
 * @property vaultId The vault.
 * @property logSeq `seq` of its last log entry.
 * @property logHeadHash `entryHash` of its last log entry.
 * @property lastChangeSeq The vault's latest change number; 0 when nothing was ever written.
 */
public data class ChangedVault(
    /** The vault. */
    public val vaultId: VaultId,
    /** `seq` of its last log entry. */
    public val logSeq: Long,
    /** `entryHash` of its last log entry. */
    public val logHeadHash: ByteString,
    /** The vault's latest change number. */
    public val lastChangeSeq: Long,
)
