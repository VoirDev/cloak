package dev.voir.cloak.spring.testhost

import dev.voir.cloak.spring.guard.CloakRequestGuard
import java.io.IOException
import java.time.Duration
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import org.springframework.http.HttpStatus
import org.springframework.web.server.ResponseStatusException

/**
 * A guard that records what it is asked and answers by the caller's host id: `limited-…` may send
 * nothing, `greedy-…` may change nothing, and for `failing-…` and `refusing-…` it breaks.
 */
class RecordingGuard : CloakRequestGuard {
    /** Changes it was asked about. */
    data class Changes(val hostUserId: String, val vaultId: UUID, val kinds: Map<String, Int>)

    /** The requests it was asked about, as caller to operation. */
    val requests: MutableList<Pair<String, String>> = CopyOnWriteArrayList()

    /** The changes it was asked about. */
    val changes: MutableList<Changes> = CopyOnWriteArrayList()

    override fun admit(hostUserId: String, operationId: String): Duration? {
        requests += hostUserId to operationId
        // As a store of the host does whose connection drops; nothing is wrong with the client's.
        if (hostUserId.startsWith("failing-")) throw IllegalStateException("The guard broke for $hostUserId.", IOException("Connection reset by peer"))
        if (hostUserId.startsWith("refusing-")) throw ResponseStatusException(HttpStatus.BAD_REQUEST)
        return if (hostUserId.startsWith("limited-")) Duration.ofMillis(1_500) else null
    }

    override fun admitChanges(hostUserId: String, vaultId: UUID, changes: Map<String, Int>): Duration? {
        this.changes += Changes(hostUserId, vaultId, changes)
        return if (hostUserId.startsWith("greedy-")) Duration.ZERO else null
    }
}
