package dev.voir.cloak.server.protocol.log

import dev.voir.cloak.server.vault.domain.Role
import kotlinx.io.bytestring.ByteString

/**
 * A user's membership as the log leaves it (`PROTOCOL.md` §7.2).
 *
 * @property role Role in the vault.
 * @property userKeyVersion Committed identity key version; only it carries the member's rights.
 * @property keysDigest `keysDigest` of that version.
 */
internal data class Membership(
    /** Role in the vault. */
    val role: Role,
    /** Committed identity key version. */
    val userKeyVersion: Int,
    /** Digest of that version. */
    val keysDigest: ByteString,
)
