package dev.voir.cloak.server.protocol.log

import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.UserId

/** The key versions the server holds, each on its user's chain of verified statements (`PROTOCOL.md` §5.2). */
internal fun interface KeyDirectory {
    /**
     * The public keys of a user's key version.
     *
     * @param userId User.
     * @param keyVersion Key version.
     * @return The keys, or `null` when the server does not hold that version.
     */
    fun keys(userId: UserId, keyVersion: Int): PublicKeys?
}
