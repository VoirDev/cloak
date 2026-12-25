package dev.voir.cloak.server.persistence

import dev.voir.cloak.server.error.CloakException
import org.jetbrains.exposed.v1.core.Transaction
import org.jetbrains.exposed.v1.core.statements.StatementContext
import org.jetbrains.exposed.v1.core.statements.StatementInterceptor
import java.util.concurrent.TimeUnit

/**
 * When one request runs out of time (`PROTOCOL.md` §13). Registered with its transaction, it refuses to
 * begin a statement after that, and gives each one no more than what is left, rounded up to whole
 * seconds as JDBC counts.
 */
internal class RequestDeadline(
    /** The end, on the clock of [System.nanoTime]. */
    private val end: Long,
) : StatementInterceptor {
    /**
     * Refuses to go on once the time is up.
     *
     * @return Nanoseconds left, above 0.
     * @throws CloakException `busy` when none are.
     */
    fun check(): Long {
        val left = end - System.nanoTime()
        if (left <= 0) throw CloakException.busy(RETRY_SECONDS)
        return left
    }

    /** Bounds the next statement by what is left. */
    override fun beforeExecution(transaction: Transaction, context: StatementContext) {
        transaction.queryTimeout = TimeUnit.NANOSECONDS.toSeconds(check()).toInt() + 1
    }

    /** Constants. */
    private companion object {
        /** Seconds to wait before trying again: the vault or the database is loaded. */
        const val RETRY_SECONDS = 5
    }
}
