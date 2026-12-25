package dev.voir.cloak.server.vault.domain

import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString

/**
 * One key version of a vault (`PROTOCOL.md` §6.2).
 *
 * @property version Key version.
 * @property previousVersion The earlier key version it carries; 0 for none.
 * @property previousWrappedKey The key of [previousVersion] wrapped by this one; `null` when that is 0.
 * @property envelopes This version sealed to the reader, one for each of their key versions that has one.
 * @property createdAt Creation instant.
 */
public data class VaultKey(
    /** Key version. */
    public val version: Int,
    /** The earlier key version it carries. */
    public val previousVersion: Int,
    /** The key of [previousVersion] wrapped by this one. */
    public val previousWrappedKey: ByteString?,
    /** This version sealed to the reader. */
    public val envelopes: List<ReceivedEnvelope>,
    /** Creation instant. */
    public val createdAt: Instant,
)
