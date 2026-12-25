package dev.voir.cloak.server.vault.domain

import dev.voir.cloak.server.identity.domain.UserId
import kotlinx.io.bytestring.ByteString

/**
 * A new vault key sealed to one member of a rotation (`PROTOCOL.md` §6.3).
 *
 * @property userId The member.
 * @property userKeyVersion The member's key version it is sealed to.
 * @property keyEnvelope The sealed key.
 */
public data class MemberEnvelope(
    /** The member. */
    public val userId: UserId,
    /** The member's key version. */
    public val userKeyVersion: Int,
    /** The sealed key. */
    public val keyEnvelope: ByteString,
)
