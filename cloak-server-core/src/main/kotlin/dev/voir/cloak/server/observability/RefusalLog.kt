package dev.voir.cloak.server.observability

import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import org.slf4j.LoggerFactory

/**
 * Logs refused requests without telling who is who.
 *
 * Refusals that suggest an attack or a broken client, such as a signature that does not verify or a
 * log entry that breaks a rule, are logged at WARN; all of them at DEBUG. A line names the operation and the code only: never
 * a user id, a host user id, a key or a body. The detail, which may name a vault's position, is
 * logged at DEBUG only.
 */
internal object RefusalLog {
    /** Logger of refusals. */
    private val logger = LoggerFactory.getLogger("dev.voir.cloak.server.refusals")

    /** Codes that suggest an attack or a client bug. */
    private val SUSPICIOUS = setOf(CloakErrorCode.BAD_SIGNATURE, CloakErrorCode.LOG_REJECTED)

    /**
     * Logs one refusal.
     *
     * @param operation The API's `operationId`.
     * @param refusal What the operation answered.
     */
    fun refused(operation: String, refusal: CloakException) {
        if (refusal.code in SUSPICIOUS) logger.warn("Cloak refused {}: {}", operation, refusal.code.code)
        if (logger.isDebugEnabled) logger.debug("Cloak refused {}: {}: {}", operation, refusal.code.code, refusal.detail)
    }
}
