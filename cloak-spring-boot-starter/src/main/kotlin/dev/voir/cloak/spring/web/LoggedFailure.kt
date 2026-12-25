package dev.voir.cloak.spring.web

import java.sql.SQLException

/**
 * What a log shows of an unexpected failure: the type, the SQL state and the stack trace of it and its
 * causes. Their messages stay out, since a database or a library quotes ids and stored values there.
 *
 * @param failure The failure.
 */
internal class LoggedFailure(failure: Throwable) :
    Exception(
        listOfNotNull(failure.javaClass.name, (failure as? SQLException)?.sqlState?.let { "[$it]" }).joinToString(" "),
        failure.cause?.let(::LoggedFailure),
        false,
        true,
    ) {
    init {
        stackTrace = failure.stackTrace
    }
}
