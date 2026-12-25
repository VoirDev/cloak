package dev.voir.cloak.server.vault.domain

import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString

/**
 * A member's own signed `vaultAcceptance` of a vault (`PROTOCOL.md` §9), as the server keeps it. A
 * client checks the signature over the head of its verified log.
 *
 * @property logSeq The accepted head of the log.
 * @property keyVersion The user's key version that signed it.
 * @property signature The signature.
 * @property acceptedAt When the server stored it; its word, unsigned.
 */
public data class VaultAcceptance(
    /** The accepted head. */
    public val logSeq: Long,
    /** The user's key version that signed. */
    public val keyVersion: Int,
    /** The signature. */
    public val signature: ByteString,
    /** When the server stored it. */
    public val acceptedAt: Instant,
)
