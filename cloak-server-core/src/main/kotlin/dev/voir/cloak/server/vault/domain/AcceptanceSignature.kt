package dev.voir.cloak.server.vault.domain

import kotlinx.io.bytestring.ByteString

/**
 * A signed `vaultAcceptance` as a client sends it (`PROTOCOL.md` §9). The server takes the head's hash
 * from its log.
 *
 * @property logSeq The head of the log the user verified and accepts.
 * @property keyVersion The user's key version that signed it.
 * @property signature The signature.
 */
public data class AcceptanceSignature(
    /** The accepted head. */
    public val logSeq: Long,
    /** The user's key version that signed. */
    public val keyVersion: Int,
    /** The signature. */
    public val signature: ByteString,
)
