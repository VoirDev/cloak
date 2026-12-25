package dev.voir.cloak.server.persistence

import org.jetbrains.exposed.v1.core.SqlLogger
import org.jetbrains.exposed.v1.core.Transaction
import org.jetbrains.exposed.v1.core.statements.StatementContext

/**
 * Logs no statement. Exposed's own logger writes each with its values at DEBUG, which would put user
 * ids and ciphertext into the log of a host that turns that level on.
 */
internal object NoSqlLog : SqlLogger {
    override fun log(context: StatementContext, transaction: Transaction) = Unit
}
