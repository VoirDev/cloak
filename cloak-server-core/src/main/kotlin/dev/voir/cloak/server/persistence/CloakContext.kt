package dev.voir.cloak.server.persistence

import dev.voir.cloak.server.CloakSettings
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.Account
import dev.voir.cloak.server.identity.persistence.IdentityLock
import dev.voir.cloak.server.identity.persistence.IdentityRepository
import dev.voir.cloak.server.observability.CloakEvents
import dev.voir.cloak.server.observability.RefusalLog
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.slf4j.LoggerFactory
import java.sql.Connection
import java.sql.SQLException
import java.sql.SQLTransientConnectionException
import java.time.Duration

/**
 * What every operation needs: the host's database, its clock and the server's settings.
 *
 * Every public operation runs through [operation], which times it, logs a refusal and reports its
 * events after it ended. Its transactions run through [OperationScope.asCaller] or
 * [OperationScope.asSigner], which refuse a deleted caller (`PROTOCOL.md` §5.7) in that one place, or
 * [OperationScope.withoutCaller] for the few operations no registered user makes.
 */
internal class CloakContext(
    /** Exposed handle on the host's data source; never the global default. */
    private val database: Database,
    /** Clock at database precision. */
    val clock: CloakClock,
    /** Timeouts, limits and the event listener. */
    val settings: CloakSettings,
) {
    /**
     * Runs one operation of the API.
     *
     * @param name The API's `operationId`.
     * @param block Operation body; it opens its transaction through the scope.
     * @return The block's result.
     */
    fun <T> operation(name: String, block: OperationScope.() -> T): T {
        val start = System.nanoTime()
        val scope = OperationScope(name, RequestDeadline(start + settings.requestTimeout.toNanos()))
        var outcome = CloakEvents.OUTCOME_OK
        try {
            return scope.block()
        } catch (refusal: CloakException) {
            outcome = refusal.code.code
            RefusalLog.refused(name, refusal)
            throw refusal
        } catch (failure: Throwable) {
            outcome = CloakErrorCode.INTERNAL_ERROR.code
            throw failure
        } finally {
            val duration = Duration.ofNanos(System.nanoTime() - start)
            scope.committed.forEach { event -> deliver { event(it) } }
            deliver { it.operationCompleted(name, outcome, duration) }
        }
    }

    /**
     * Runs a short read outside any operation, such as an adapter's check of its caller; it reports
     * no events.
     *
     * @param block Transaction body.
     * @return The block's result.
     * @throws CloakException `busy` when the database ran out of time or cannot be reached.
     */
    fun <T> unrecorded(block: () -> T): T = timed(RequestDeadline(System.nanoTime() + settings.statementTimeout.toNanos()), block)

    /**
     * Runs one transaction within the time left, mapping a failure that applied nothing and may pass to
     * `busy`. It runs at `READ COMMITTED` whatever the host's data source defaults to: what a request
     * reads after it locked a row must be current.
     */
    private fun <T> timed(deadline: RequestDeadline, block: () -> T): T {
        var begun = false
        try {
            return transaction(database, transactionIsolation = Connection.TRANSACTION_READ_COMMITTED) {
                registerInterceptor(deadline)
                // An integer this server chose, never input.
                exec("set local statement_timeout = ${settings.statementTimeout.toMillis()}")
                begun = true
                block().also { deadline.check() }
            }
        } catch (failure: SQLException) {
            throw busyOrNull(failure, begun) ?: failure
        }
    }

    /** Reports one event; a failing listener is logged, never the request's failure. */
    private fun deliver(event: (CloakEvents) -> Unit) {
        try {
            event(settings.events)
        } catch (failure: Exception) {
            logger.warn("A Cloak event listener failed", failure)
        }
    }

    /** One operation in progress: its transactions and the events they record. */
    inner class OperationScope(
        /** The API's `operationId`. */
        val name: String,
        /** When the operation runs out of time. */
        private val deadline: RequestDeadline,
    ) : EventRecorder {
        /** Events of the transaction in progress; reported only if it commits. */
        private val pending = mutableListOf<(CloakEvents) -> Unit>()

        /** Events of committed transactions, reported once the operation ended. */
        internal val committed = mutableListOf<(CloakEvents) -> Unit>()

        /** Records an event, reported after the transaction commits. */
        override fun record(event: (CloakEvents) -> Unit) {
            pending += event
        }

        /**
         * Runs a transaction that reads for a user, refusing them first when they are deleted.
         *
         * @param caller The user making the request.
         * @param block Transaction body; a thrown exception rolls everything back.
         * @return The block's result.
         * @throws CloakException `identity_deleted` when the caller is deleted, `busy` when it ran out of time.
         */
        fun <T> asCaller(caller: UserId, block: () -> T): T =
            run {
                if (IdentityRepository.account(caller)?.deleted == true) throw CloakException.identityDeleted()
                block()
            }

        /**
         * Runs a transaction for something a user signed (`PROTOCOL.md` §13). What it signs is checked
         * against the caller's current keys.
         *
         * It locks the caller's identity before anything else, so their keys are neither replaced nor
         * deleted while the request runs, and nobody else's.
         *
         * @param caller The user making the request.
         * @param lock How to lock the caller's row.
         * @param before Checks what is cheap, given the caller's account, before anything is locked.
         * @param block Transaction body, given the caller's account; a thrown exception rolls everything back.
         * @return The block's result.
         * @throws CloakException `identity_required` or `identity_deleted` when the caller has no identity,
         *   `busy` when it ran out of time.
         */
        fun <T> asSigner(
            caller: UserId,
            lock: IdentityLock,
            before: (Account) -> Unit = {},
            block: (Account) -> T,
        ): T {
            return run {
                before(living(caller, lock = null))
                block(living(caller, lock))
            }
        }

        /** The caller's account, which must be there and not deleted. */
        private fun living(userId: UserId, lock: IdentityLock?): Account {
            val account = IdentityRepository.account(userId, lock) ?: throw CloakException.identityRequired()
            return account.takeUnless { it.deleted } ?: throw CloakException.identityDeleted()
        }

        /**
         * Runs a transaction no registered user makes: a registration, which checks the new user
         * itself, or the host's own removal of a user or a node.
         *
         * @param block Transaction body.
         * @return The block's result.
         * @throws CloakException `busy` when it ran out of time.
         */
        fun <T> withoutCaller(block: () -> T): T = run(block)

        /** Runs one transaction, and keeps its events if it commits. */
        private fun <T> run(block: () -> T): T {
            pending.clear()
            val result = try {
                timed(deadline, block)
            } catch (failure: Throwable) {
                pending.clear()
                throw failure
            }
            committed += pending
            pending.clear()
            return result
        }
    }

    /** Logging and SQL state mapping. */
    private companion object {
        /** Logger of listener failures. */
        val logger = LoggerFactory.getLogger(CloakContext::class.java)

        /** SQL state of a statement that ran out of time, waiting for a lock included. */
        const val QUERY_CANCELED = "57014"

        /** SQL state of a deadlock PostgreSQL broke by aborting this transaction. */
        const val DEADLOCK_DETECTED = "40P01"

        /** SQL state of a transaction that could not be serialized with another. */
        const val SERIALIZATION_FAILURE = "40001"

        /**
         * Classes of SQL states of a database that takes no connection now: a connection failure, too
         * many connections, and a server starting up or shutting down.
         */
        val UNREACHABLE_CLASSES = setOf("08", "53", "57")

        /** Seconds to wait after a statement ran out of time: the database is loaded. */
        const val RETRY_AFTER_TIMEOUT_SECONDS = 5

        /** Seconds to wait after a transaction lost to another: that one is done by then. */
        const val RETRY_AFTER_CONFLICT_SECONDS = 1

        /**
         * A `busy` refusal for a timed-out, deadlocked or unserializable statement, or a
         * database that could not be reached before the transaction began, else `null`. A connection
         * lost later is no `busy`: nobody can tell whether the commit was applied.
         */
        fun busyOrNull(failure: SQLException, begun: Boolean): CloakException? {
            val causes = generateSequence<Throwable>(failure) { it.cause }.filterIsInstance<SQLException>().toList()
            val state = causes.firstNotNullOfOrNull { it.sqlState }
            val unreachable = !begun && (state?.take(2) in UNREACHABLE_CLASSES || causes.any { it is SQLTransientConnectionException })
            return when {
                state == QUERY_CANCELED -> CloakException.busy(RETRY_AFTER_TIMEOUT_SECONDS)
                state == DEADLOCK_DETECTED || state == SERIALIZATION_FAILURE -> CloakException.busy(RETRY_AFTER_CONFLICT_SECONDS)
                unreachable -> {
                    logger.warn("The Cloak database cannot be reached", failure)
                    CloakException.busy(RETRY_AFTER_TIMEOUT_SECONDS)
                }
                else -> null
            }
        }
    }
}
