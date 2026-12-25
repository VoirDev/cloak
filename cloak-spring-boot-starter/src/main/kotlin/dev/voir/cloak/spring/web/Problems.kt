package dev.voir.cloak.spring.web

import dev.voir.cloak.api.models.ErrorCode
import dev.voir.cloak.api.models.FieldError
import dev.voir.cloak.api.models.LogRejection
import dev.voir.cloak.api.models.Problem
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.spring.observability.RequestMeters
import dev.voir.cloak.spring.web.mapping.Wire
import dev.voir.cloak.spring.web.mapping.toApi
import org.slf4j.LoggerFactory
import org.slf4j.MDC
import java.net.URI
import java.util.UUID

/**
 * Builds the RFC 9457 problems every Cloak failure is answered with, in and outside Spring MVC, and
 * counts them.
 *
 * @property meters Counts refusals.
 */
internal class Problems(
    private val meters: RequestMeters,
) {
    /**
     * Builds the problem a request is answered with.
     *
     * @param failure Why the request failed.
     * @param instance Path of the failing request.
     * @param traceId Correlation id for the server logs.
     * @return The problem.
     */
    fun of(failure: CloakException, instance: String, traceId: String = traceId()): Problem {
        meters.refused(failure.code.code)
        return Problem(
            type = URI("urn:cloak:problem:${failure.code.code}"),
            title = failure.code.title,
            status = failure.code.status,
            detail = failure.detail,
            instance = instance,
            code = checkNotNull(ErrorCode.fromValue(failure.code.code)) { "Code ${failure.code.code} is missing from the spec" },
            traceId = traceId,
            reason = failure.reason?.let { checkNotNull(LogRejection.fromValue(it)) { "Reason $it is missing from the spec" } },
            vaultId = failure.vaultId?.let { Wire.uuid(it.value) },
            change = failure.change,
            changes = failure.changes?.toApi(),
            vaultIds = failure.vaultIds.map { Wire.uuid(it.value) }.ifEmpty { null },
            userIds = failure.userIds.map { Wire.uuid(it.value) }.ifEmpty { null },
            userId = failure.userId?.let { Wire.uuid(it.value) },
            currentVersion = failure.currentVersion?.toLong(),
            role = failure.role?.let(Wire::role),
            errors = failure.fieldErrors.map { FieldError(it.pointer, it.code, it.message) }.ifEmpty { null },
        )
    }

    /**
     * Builds the problem of a request refused before its operation ran, and logs it as the core logs
     * its own: at DEBUG, by operation and code.
     *
     * @param refusal What the caller is answered.
     * @param operation The operation asked for, if the request reached one.
     * @param instance Path of the failing request.
     * @return The problem.
     */
    fun refused(refusal: CloakException, operation: String?, instance: String): Problem {
        logger.debug("Cloak refused {}: {}: {}", operation ?: "a request", refusal.code.code, refusal.detail)
        return of(refusal, instance)
    }

    /** Trace ids and the logger. */
    companion object {
        /** The core's logger of refusals, which this one adds to. */
        private val logger = LoggerFactory.getLogger("dev.voir.cloak.server.refusals")

        /**
         * Returns the tracing system's trace id when there is one, else a fresh random id.
         *
         * @return The trace id.
         */
        fun traceId(): String = MDC.get("traceId") ?: UUID.randomUUID().toString().replace("-", "")
    }
}
