package dev.voir.cloak.server.vault.domain

import kotlinx.io.bytestring.ByteString

/**
 * One version of a vault key sealed to one recipient (`PROTOCOL.md` §6.3).
 *
 * @property keyVersion The vault key version.
 * @property keyEnvelope The sealed key.
 */
public data class VersionEnvelope(
    /** The vault key version. */
    public val keyVersion: Int,
    /** The sealed key. */
    public val keyEnvelope: ByteString,
)
