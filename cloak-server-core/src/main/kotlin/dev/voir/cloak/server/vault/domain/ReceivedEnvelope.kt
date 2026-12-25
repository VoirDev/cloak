package dev.voir.cloak.server.vault.domain

import kotlinx.io.bytestring.ByteString

/** One version of the vault key sealed to one key version of its recipient (`PROTOCOL.md` §6.3). */
public data class ReceivedEnvelope(
    /** The recipient's key version it is sealed to. */
    public val userKeyVersion: Int,
    /** The sealed key. */
    public val keyEnvelope: ByteString,
)
