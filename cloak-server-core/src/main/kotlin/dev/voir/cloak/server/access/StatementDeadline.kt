package dev.voir.cloak.server.access

import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/** The `notAfter` of a signed statement, which keeps a captured one from being sent much later (`PROTOCOL.md` §5.7). */
internal object StatementDeadline {
    /** How far ahead a statement may be dated. */
    private val MAX_AHEAD = 10.minutes

    /**
     * Refuses a statement that has expired or is dated too far ahead.
     *
     * @param notAfter Unix time in seconds after which the statement is refused.
     * @param now The server's time.
     * @param pointer JSON Pointer of [notAfter].
     */
    fun check(notAfter: Long, now: Instant, pointer: String) {
        Validation.require(notAfter >= now.epochSeconds, pointer, "expired", "The statement has expired; sign a new one.")
        Validation.require(notAfter <= (now + MAX_AHEAD).epochSeconds, pointer, "maximum", "At most $MAX_AHEAD ahead.")
    }
}
