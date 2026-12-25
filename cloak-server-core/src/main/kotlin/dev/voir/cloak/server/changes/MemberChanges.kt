package dev.voir.cloak.server.changes

import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.ReceivedEnvelope
import dev.voir.cloak.server.vault.persistence.MemberRow

/**
 * Invites and removes members, changes roles, records replaced keys and hands vaults over.
 *
 * @property session The request.
 * @property appender Appends to the logs.
 */
internal class MemberChanges(
    private val session: ChangeSession,
    private val appender: LogAppender,
) {
    /**
     * Invites a person with the vault keys sealed to them (`PROTOCOL.md` §12.4).
     *
     * @param work The vault.
     * @param change The change.
     * @param pointer JSON Pointer of it.
     */
    fun add(work: VaultWork, change: CloakChange.AddMember, pointer: String) {
        change.log.subjectUserId?.let { requireAddable(work, it, change.log.subjectKeyVersion) }
        appender.append(work, change.log, "$pointer/log")
        val userId = checkNotNull(change.log.subjectUserId) { "The log took a member_added without a subject" }
        requireVersions(work, change, pointer)
        val limit = Limits.MAX_MEMBERS_PER_VAULT
        Validation.require(work.memberCount < limit, "$pointer/log", "max_members", "The vault has $limit members already.")
        session.invitations.requireRoom(userId, session.caller, "$pointer/log")
        val membership = work.state.members.getValue(userId)
        work.putMember(MemberRow(work.id, userId, membership, addedByUserId = session.caller, acceptance = null))
        for (envelope in change.keyEnvelopes) {
            work.putEnvelope(userId, envelope.keyVersion, ReceivedEnvelope(membership.userKeyVersion, envelope.keyEnvelope))
        }
    }

    /** Refuses someone who cannot be added with this key version. */
    private fun requireAddable(work: VaultWork, userId: UserId, keyVersion: Int?) {
        val account = session.accountOf(userId) ?: throw CloakException.identityRequired(userId)
        if (userId in work.members) throw CloakException(CloakErrorCode.ALREADY_EXISTS, "The user is already a member.")
        if (account.deleted) throw CloakException.identityDeleted(userId)
        if (keyVersion != null && keyVersion != account.keyVersion) throw CloakException.keysReplaced(account.keyVersion, userId)
    }

    /** Refuses envelopes of versions the vault does not have, or without its current key. */
    private fun requireVersions(work: VaultWork, change: CloakChange.AddMember, pointer: String) {
        val current = work.state.keyVersion
        change.keyEnvelopes.forEachIndexed { index, envelope ->
            Validation.require(
                envelope.keyVersion <= current,
                "$pointer/keyEnvelopes/$index/keyVersion",
                "maximum",
                "The vault's newest key version is $current.",
            )
        }
        if (change.keyEnvelopes.none { it.keyVersion == current }) {
            throw CloakException.vaultChanged("The envelopes hold no key of the current version, $current.")
        }
    }

    /**
     * Appends an entry about a member that needs nothing beside it.
     *
     * @param work The vault.
     * @param change The change.
     * @param pointer JSON Pointer of it.
     */
    fun append(work: VaultWork, change: CloakChange.AppendEntry, pointer: String) {
        val log = change.log
        // As the vault has them before the entry.
        val subject = log.subjectUserId?.let(work.members::get)
        appender.append(work, log, "$pointer/log")
        if (subject == null) return
        when (log.kind) {
            LogEntryKind.MEMBER_ROLE_SET -> if (log.role?.let(subject.membership.role::includes) != true) requireNewestKeys(subject)
            LogEntryKind.OWNERSHIP_TRANSFERRED -> requireAccepted(subject)
            else -> Unit
        }
    }

    /** Refuses more rights for a member whose keys the vault commits are replaced (`PROTOCOL.md` §7.2). */
    private fun requireNewestKeys(member: MemberRow) {
        val account = requireLiving(member.userId)
        if (account.keyVersion != member.membership.userKeyVersion) throw CloakException.keysReplaced(account.keyVersion, member.userId)
    }

    /** Refuses a new owner who has not accepted the vault with their current keys (`PROTOCOL.md` §12.3). */
    private fun requireAccepted(member: MemberRow) {
        if (!member.hasAccepted(requireLiving(member.userId).keyVersion)) throw CloakException.notAccepted(member.userId)
    }

    /** The account of a member who is not deleted. */
    private fun requireLiving(userId: UserId) =
        checkNotNull(session.accountOf(userId)) { "A member has no account" }.also { if (it.deleted) throw CloakException.identityDeleted(userId) }
}
