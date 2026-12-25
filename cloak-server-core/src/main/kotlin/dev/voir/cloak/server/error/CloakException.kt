package dev.voir.cloak.server.error

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.section.domain.SectionHeaderPage
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId

/**
 * An expected failure of a Cloak operation, carrying everything an adapter needs to render the
 * RFC 9457 problem.
 *
 * Operations throw it inside their transaction, so nothing of the failed request is stored.
 * [detail] never contains secrets or ciphertext.
 */
public class CloakException(
    /** Stable error code. */
    public val code: CloakErrorCode,
    /** Explanation of this occurrence. */
    public val detail: String,
    /** The current version, for `credentials_version_conflict` and `identity_version_conflict`. */
    public val currentVersion: Int? = null,
    /** Violated rules, for `validation_failed`. */
    public val fieldErrors: List<FieldError> = emptyList(),
    /** Role the caller needs, for `role_required`. */
    public val role: Role? = null,
    /** Seconds to wait before retrying, for `busy` and `rate_limited`. */
    public val retryAfterSeconds: Int? = null,
    /** The vault a change was refused for. */
    public val vaultId: VaultId? = null,
    /** Index of the refused change; `null` when none alone is the cause. */
    public val change: Int? = null,
    /** The log rule broken, by its name in `PROTOCOL.md` §7, for `log_rejected`. */
    public val reason: String? = null,
    /** Whom an identity or acceptance refusal concerns, when it is not the caller. */
    public val userId: UserId? = null,
    /** The members whose envelopes do not fit, for a rotation refused with `vault_changed`. */
    public val userIds: List<UserId> = emptyList(),
    /** The vaults concerned, for `identity_in_vaults`. */
    public val vaultIds: List<VaultId> = emptyList(),
    /** What was written since the checkpoint of a rotation refused with `vault_changed`, its first page. */
    public val changes: SectionHeaderPage? = null,
) : RuntimeException("${code.code}: $detail") {
    /**
     * Returns this refusal naming the change of a request it came from.
     *
     * @param index The change's index.
     * @param vault The change's vault.
     * @return The same refusal with [change] and [vaultId] set.
     */
    internal fun forChange(index: Int, vault: VaultId): CloakException =
        CloakException(
            code, detail, currentVersion, fieldErrors, role, retryAfterSeconds, vaultId ?: vault, change ?: index, reason, userId, userIds, vaultIds,
            changes,
        ).also { it.stackTrace = stackTrace }

    /** Factories for the failures several operations share. */
    internal companion object {
        /**
         * A single invalid field.
         *
         * @param pointer JSON Pointer to the value.
         * @param rule Violated rule.
         * @param message Explanation.
         * @return A `validation_failed` exception.
         */
        fun invalid(pointer: String, rule: String, message: String): CloakException =
            CloakException(
                code = CloakErrorCode.VALIDATION_FAILED,
                detail = "The request has 1 invalid field.",
                fieldErrors = listOf(FieldError(pointer, rule, message)),
            )

        /**
         * A role too weak for the operation.
         *
         * @param needed Weakest role that may do it.
         * @param action What the caller tried, for the detail.
         * @return A `role_required` exception.
         */
        fun roleRequired(needed: Role, action: String): CloakException =
            CloakException(CloakErrorCode.ROLE_REQUIRED, "You need the ${needed.code} role to $action.", role = needed)

        /**
         * A missing or hidden resource.
         *
         * @param what Kind of resource, for the detail.
         * @return A `not_found` exception.
         */
        fun notFound(what: String): CloakException =
            CloakException(CloakErrorCode.NOT_FOUND, "The $what does not exist or is not visible to you.")

        /**
         * A vault that moved on since the client read it.
         *
         * @param detail What changed.
         * @return A `vault_changed` exception.
         */
        fun vaultChanged(detail: String): CloakException = CloakException(CloakErrorCode.VAULT_CHANGED, "$detail Read the vault again.")

        /**
         * A vault without a standing acceptance of the caller, or of a member the request names.
         *
         * @param userId The member, when it is not the caller.
         * @return A `not_accepted` exception.
         */
        fun notAccepted(userId: UserId? = null): CloakException =
            CloakException(
                CloakErrorCode.NOT_ACCEPTED,
                if (userId == null) "Accept the vault with your current keys first." else "The member has not accepted the vault with their current keys.",
                userId = userId,
            )

        /** A node that was deleted or removed, for good. */
        fun nodeEnded(): CloakException = CloakException(CloakErrorCode.NODE_ENDED, "The node was deleted or removed from the vault.")

        /**
         * The caller, or a user the request names, has no identity.
         *
         * @param userId The user, when it is not the caller.
         * @return An `identity_required` exception.
         */
        fun identityRequired(userId: UserId? = null): CloakException =
            CloakException(
                CloakErrorCode.IDENTITY_REQUIRED,
                "${if (userId == null) "You" else "The user"} must register an identity first.",
                userId = userId,
            )

        /**
         * The caller, or a user the request names, is deleted.
         *
         * @param userId The user, when it is not the caller.
         * @return An `identity_deleted` exception.
         */
        fun identityDeleted(userId: UserId? = null): CloakException =
            CloakException(
                CloakErrorCode.IDENTITY_DELETED,
                "${if (userId == null) "Your" else "The user's"} identity was deleted.",
                userId = userId,
            )

        /**
         * A request names a key version that is not the user's current one (`PROTOCOL.md` §13).
         *
         * @param currentVersion The current version.
         * @param userId The user, when it is not the caller.
         * @return An `identity_version_conflict` exception.
         */
        fun keysReplaced(currentVersion: Int, userId: UserId? = null): CloakException =
            CloakException(
                CloakErrorCode.IDENTITY_VERSION_CONFLICT,
                if (userId == null) "Your keys were replaced on another device." else "The user replaced their keys; use the newest ones.",
                currentVersion = currentVersion,
                userId = userId,
            )

        /**
         * The request could not be finished in time.
         *
         * @param retryAfterSeconds Seconds to wait before retrying.
         * @return A `busy` exception.
         */
        fun busy(retryAfterSeconds: Int): CloakException =
            CloakException(
                CloakErrorCode.BUSY,
                "The vault is busy or the request ran out of time; nothing was applied. Retry later.",
                retryAfterSeconds = retryAfterSeconds,
            )
    }
}
