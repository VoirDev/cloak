package dev.voir.cloak.spring.guard

import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.spring.web.HostFailure
import dev.voir.cloak.spring.web.RequestRefusal
import java.time.Duration
import kotlin.uuid.toJavaUuid

/**
 * Asks the host's [CloakRequestGuard] and turns its answer into `429 rate_limited`.
 *
 * @property guard The host's request guard.
 */
internal class Admission(
    private val guard: CloakRequestGuard,
) {
    /**
     * Asks whether a request may go on.
     *
     * @param caller Who asks.
     * @param operationId The operation asked for.
     * @throws RequestRefusal `rate_limited` when the guard refuses.
     */
    fun admit(caller: HostUserId, operationId: String): Unit = refuseFor(HostFailure.asking { guard.admit(caller.value, operationId) })

    /**
     * Asks whether changes of a vault may go on.
     *
     * @param caller Who asks.
     * @param vaultId The vault.
     * @param changes How many changes of each kind the request makes there.
     * @throws RequestRefusal `rate_limited` when the guard refuses.
     */
    fun admitChanges(caller: HostUserId, vaultId: VaultId, changes: Map<String, Int>): Unit =
        refuseFor(HostFailure.asking { guard.admitChanges(caller.value, vaultId.value.toJavaUuid(), changes) })

    /** Refuses with [wait] in whole seconds, rounded up, at least one; `null` refuses nothing. */
    private fun refuseFor(wait: Duration?) {
        if (wait == null) return
        val seconds = wait.plusNanos(NANOS_PER_SECOND - 1).seconds.coerceIn(1, Int.MAX_VALUE.toLong()).toInt()
        throw RequestRefusal(CloakException(CloakErrorCode.RATE_LIMITED, "Too many requests; retry later.", retryAfterSeconds = seconds))
    }

    /** Units. */
    private companion object {
        /** Nanoseconds in a second. */
        const val NANOS_PER_SECOND = 1_000_000_000L
    }
}
