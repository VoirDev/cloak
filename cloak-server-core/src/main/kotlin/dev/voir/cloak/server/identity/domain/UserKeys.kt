package dev.voir.cloak.server.identity.domain

/**
 * Every key version of a user, oldest first.
 *
 * @property userId The user.
 * @property hostUserId The host's id of the user, from which [userId] derives; `null` once deleted.
 * @property deleted Whether the identity is deleted (`PROTOCOL.md` §5.7); its key versions stay.
 * @property versions Key statements, oldest first.
 */
public data class UserKeys(
    /** The user. */
    public val userId: UserId,
    /** The host's id of the user; `null` once deleted. */
    public val hostUserId: HostUserId?,
    /** Whether the identity is deleted. */
    public val deleted: Boolean,
    /** Key statements, oldest first. */
    public val versions: List<KeyStatement>,
)
