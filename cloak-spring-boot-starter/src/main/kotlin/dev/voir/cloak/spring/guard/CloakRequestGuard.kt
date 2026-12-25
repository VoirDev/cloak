package dev.voir.cloak.spring.guard

import java.time.Duration
import java.util.UUID

/**
 * Limits how often the host's users call Cloak and how much they change, such as with a rate limiter
 * the host already runs. Declare one as a bean: Cloak does not start without it. Cloak bounds sizes and
 * never frequency, so nothing else bounds how fast a member lengthens a vault's log or fills the vault.
 * Implementable from Java.
 *
 * It sees who calls which operation, and which vault they change with how many changes of each kind:
 * never a name, a node or any other part of a body. `docs/backend.md` says what it has to bound.
 */
public interface CloakRequestGuard {
    /**
     * Decides whether a request may go on. Asked once per request, after the caller is resolved and
     * before the body is read.
     *
     * @param hostUserId The host's id of the caller, as its [dev.voir.cloak.spring.auth.CloakPrincipalResolver] gave it.
     * @param operationId The API operation asked for, such as `applyChanges` or `listCheckpointLeaves`.
     * @return `null` to let the request through, or how long the caller should wait before trying
     *   again, which refuses it with `429 rate_limited` and a `Retry-After` of at least one second.
     */
    public fun admit(hostUserId: String, operationId: String): Duration?

    /**
     * Decides whether changes of a vault may go on. Asked after the body is parsed and before the
     * database is read, once for an `applyChanges`, which may hold thousands of changes.
     *
     * @param hostUserId The host's id of the caller, as for [admit].
     * @param vaultId The vault they ask to change; whether it exists, or they are in it, is not checked yet.
     * @param changes How many changes of each kind the request makes there, such as
     *   `{add_member=5, write_section=2}`. A kind is the change's `type`, or for an `append_entry`
     *   the kind of its log entry, such as `member_removed`.
     * @return `null` to let all of them through, or how long the caller should wait before trying
     *   again, which refuses the whole request as [admit] does.
     */
    public fun admitChanges(hostUserId: String, vaultId: UUID, changes: Map<String, Int>): Duration?
}
