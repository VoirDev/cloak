package dev.voir.cloak.server.changes

import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.protocol.log.LogRefusal
import dev.voir.cloak.server.protocol.log.LogViolation

/** The answers to log entries a member would refuse, as the contract's `LogRejection` lists them. */
internal object LogRefusals {
    /**
     * Answers a violation.
     *
     * @param violation What the entry breaks.
     * @param keyVersion The caller's current key version.
     * @param pointer JSON Pointer of the entry.
     * @return The refusal.
     */
    fun of(violation: LogViolation, keyVersion: Int, pointer: String): CloakException =
        when (violation.refusal) {
            LogRefusal.BROKEN_CHAIN, LogRefusal.WRONG_KEY_VERSION ->
                CloakException.vaultChanged("The vault's log or key moved on; read it and sign entry ${violation.seq} for it.")
            LogRefusal.VAULT_DELETED -> CloakException.notFound("vault")
            LogRefusal.MALFORMED -> CloakException.invalid(pointer, "format", "The entry has no signed form.")
            LogRefusal.BAD_SIGNATURE ->
                CloakException(CloakErrorCode.BAD_SIGNATURE, "The signature of entry ${violation.seq} is refused: ${violation.reason}.")
            LogRefusal.SUPERSEDED_KEYS -> CloakException.keysReplaced(keyVersion)
            LogRefusal.NOT_AUTHORIZED ->
                violation.neededRole?.let { CloakException.roleRequired(it, "sign this entry") } ?: rejected(violation)
            else -> rejected(violation)
        }

    /** An entry the log's rules refuse, without a code of its own. */
    private fun rejected(violation: LogViolation): CloakException =
        CloakException(
            CloakErrorCode.LOG_REJECTED,
            "Entry ${violation.seq} breaks a rule of the log: ${violation.reason}.",
            reason = violation.reason,
        )
}
