package dev.voir.cloak.server.protocol.log

import dev.voir.cloak.server.protocol.SignatureRefusal
import dev.voir.cloak.server.vault.domain.Role

/**
 * An entry refused by the rules of the vault log.
 *
 * @property refusal The rule it breaks.
 * @property seq Its place in the log.
 * @property neededRole For [LogRefusal.NOT_AUTHORIZED], the weakest role that may do it; `null` when
 *   no role may.
 * @property signature For [LogRefusal.BAD_SIGNATURE], why the signature is refused.
 */
internal class LogViolation(
    /** The rule it breaks. */
    val refusal: LogRefusal,
    /** Its place in the log. */
    val seq: Long,
    /** The weakest role that may do it. */
    val neededRole: Role? = null,
    /** Why the signature is refused. */
    val signature: SignatureRefusal? = null,
) : Exception("${signature?.code ?: refusal.code} at seq $seq") {
    /** The reason as the test vectors name it. */
    val reason: String get() = signature?.code ?: refusal.code
}
