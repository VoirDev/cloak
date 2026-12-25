package dev.voir.cloak.server.identity.persistence

import dev.voir.cloak.server.identity.domain.UserId

/** What a request needs to know about a user, without their bundles. */
internal data class Account(
    /** The user. */
    val userId: UserId,
    /** Current key version. */
    val keyVersion: Int,
    /** Current credentials version. */
    val credentialsVersion: Int,
    /** Whether the identity was deleted. */
    val deleted: Boolean,
)
