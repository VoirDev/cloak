package dev.voir.cloak.server.identity

import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.IdentityRepository
import dev.voir.cloak.server.protocol.log.KeyDirectory

/**
 * The key versions one request names, read at once before its first change. The server stores a key
 * version only after its statement verified, so what it holds is what every reader verifies too.
 */
internal class KnownKeys(versions: Collection<Pair<UserId, Int>>) : KeyDirectory {
    /** The keys by user and version. */
    private val keys = IdentityRepository.keys(versions)

    override fun keys(userId: UserId, keyVersion: Int): PublicKeys? = keys[userId to keyVersion]
}
