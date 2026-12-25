package dev.voir.cloak.server.identity.domain

/**
 * Result of loading several users' key versions.
 *
 * @property items Key versions of every user that has an identity.
 * @property missingUserIds Requested users without an identity.
 */
public data class UserKeysBatch(
    /** Key versions of users with an identity. */
    public val items: List<UserKeys>,
    /** Requested users without an identity. */
    public val missingUserIds: List<UserId>,
)
