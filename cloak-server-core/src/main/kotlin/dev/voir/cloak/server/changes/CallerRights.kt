package dev.voir.cloak.server.changes

import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.persistence.Account
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.persistence.MemberRow

/**
 * What a member may ask the server for at all (`PROTOCOL.md` §12.4): with their current keys, in a vault
 * they accepted, with a role that may do it. The log's own rules decide the rest.
 *
 * @property account The caller.
 */
internal class CallerRights(
    private val account: Account,
) {
    /**
     * Refuses a change signed with other keys than the caller's current ones, before anything else is said
     * about it: a device whose keys were replaced learns that first (`PROTOCOL.md` §13).
     *
     * @param change The change.
     * @throws CloakException `identity_version_conflict`.
     */
    fun requireCurrentKeys(change: CloakChange) {
        if (change.signedWith.any { it != account.keyVersion }) throw CloakException.keysReplaced(account.keyVersion)
    }

    /**
     * Refuses a change the caller may not make.
     *
     * @param member Their membership.
     * @param change The change.
     * @param subject The membership of the person it is about, when they have one.
     * @throws CloakException `not_accepted` or `role_required`.
     */
    fun require(member: MemberRow, change: CloakChange, subject: MemberRow?) {
        if (!member.hasAccepted(account.keyVersion) && !mayWithoutAcceptance(member, change, subject)) throw CloakException.notAccepted()
        val needed = weakestRole(change)
        if (!member.membership.role.includes(needed)) throw CloakException.roleRequired(needed, "make this change")
    }

    /** What someone may do whose acceptance is not signed with their current keys. */
    private fun mayWithoutAcceptance(member: MemberRow, change: CloakChange, subject: MemberRow?): Boolean = when {
        change is CloakChange.AcceptVault || change.leaves(account.userId) || change.appends(LogEntryKind.MEMBER_KEYS_REPLACED) -> true
        member.acceptance == null -> false
        change is CloakChange.RotateVault || change.appends(LogEntryKind.MEMBER_REMOVED) || change.appends(LogEntryKind.VAULT_DELETED) -> true
        change is CloakChange.AppendEntry && change.log.kind == LogEntryKind.MEMBER_ROLE_SET -> {
            val (before, after) = subject?.membership?.role to change.log.role
            before != null && after != null && after < before
        }
        else -> false
    }

    /** The weakest role that may ever make a change; the log may ask for a stronger one. */
    private fun weakestRole(change: CloakChange): Role = when (change) {
        is CloakChange.CreateVault, is CloakChange.AcceptVault -> Role.VIEWER
        is CloakChange.WriteSection, is CloakChange.DeleteNode -> Role.EDITOR
        is CloakChange.AddMember, is CloakChange.RotateVault -> Role.ADMIN
        is CloakChange.AppendEntry -> when (change.log.kind) {
            LogEntryKind.MEMBER_KEYS_REPLACED -> Role.VIEWER
            LogEntryKind.OWNERSHIP_TRANSFERRED, LogEntryKind.VAULT_DELETED -> Role.OWNER
            else -> if (change.leaves(account.userId)) Role.VIEWER else Role.ADMIN
        }
    }
}
