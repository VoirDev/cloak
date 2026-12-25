package dev.voir.cloak.server.protocol.log

import dev.voir.cloak.server.protocol.Messages
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultKind

/**
 * The rules of each kind of entry, in the order of `PROTOCOL.md` §7.2. The chain, the signer and the
 * signatures were checked before ([VaultLogReader]).
 *
 * @property state The vault's state before the entry.
 * @property entry The entry.
 * @property keys Key versions the server holds.
 */
internal class EntryRules(
    /** The vault's state before the entry. */
    private val state: LogState,
    /** The entry. */
    private val entry: LogFields,
    /** Key versions the server holds. */
    private val keys: KeyDirectory,
) {
    /** The subject's membership; `null` when they are no member. */
    private val subject: Membership? = entry.subjectUserId?.let(state.members::get)

    /** The author's role; `null` for the creator of a new vault. */
    private val authorRole: Role? = state.members[entry.authorUserId]?.role

    /**
     * Checks the entry.
     *
     * @throws LogViolation when it breaks a rule.
     */
    fun check() {
        checkFields()
        if (!fitsState()) refuse(LogRefusal.INVALID_ENTRY)
        checkRight()
        checkNewKeys()
    }

    /** Checks which fields are set, and the vault key version. */
    private fun checkFields() {
        if (!LogField.fit(entry)) refuse(LogRefusal.UNEXPECTED_FIELD)
        val keyVersion = when (entry.kind) {
            LogEntryKind.VAULT_CREATED -> 1
            LogEntryKind.KEY_ROTATED -> state.keyVersion + 1
            else -> state.keyVersion
        }
        if (entry.keyVersion != keyVersion) refuse(LogRefusal.WRONG_KEY_VERSION)
    }

    /** Whether the vault and the subject are in the state the kind needs. */
    private fun fitsState(): Boolean {
        if (state.vaultKind == VaultKind.PERSONAL && !entry.kind.fitsPersonalVault) return false
        val committed = subject != null && subject.keysDigest == entry.subjectKeys && subject.userKeyVersion == entry.subjectKeyVersion
        val bringsOwnKeys = entry.isAboutAuthor && entry.subjectKeyVersion == entry.authorKeyVersion
        return when (entry.kind) {
            LogEntryKind.VAULT_CREATED -> bringsOwnKeys && entry.role == Role.OWNER
            LogEntryKind.MEMBER_ADDED -> subject == null && entry.role != Role.OWNER
            LogEntryKind.MEMBER_REMOVED -> committed
            LogEntryKind.MEMBER_ROLE_SET -> committed && entry.role != Role.OWNER && entry.role != subject.role
            LogEntryKind.MEMBER_KEYS_REPLACED -> bringsOwnKeys
            LogEntryKind.OWNERSHIP_TRANSFERRED -> committed && !entry.isAboutAuthor
            LogEntryKind.KEY_ROTATED, LogEntryKind.VAULT_DELETED -> true
        }
    }

    /** Checks the author's right. Anyone may leave but the owner. */
    private fun checkRight() {
        when (entry.kind) {
            LogEntryKind.VAULT_CREATED, LogEntryKind.MEMBER_KEYS_REPLACED -> Unit
            LogEntryKind.MEMBER_ADDED -> requireRole(managerOf(entry.role))
            LogEntryKind.MEMBER_ROLE_SET -> requireManager(managerOf(subject?.role, entry.role))
            LogEntryKind.MEMBER_REMOVED ->
                if (!entry.isAboutAuthor) {
                    requireRole(managerOf(subject?.role))
                } else if (authorRole == Role.OWNER) {
                    refuse(LogRefusal.NO_OWNER)
                }
            LogEntryKind.KEY_ROTATED -> requireRole(Role.ADMIN)
            LogEntryKind.OWNERSHIP_TRANSFERRED, LogEntryKind.VAULT_DELETED -> requireRole(Role.OWNER)
        }
    }

    /** Checks keys the log has not committed yet, in the order of `PROTOCOL.md` §7.2: ones the server holds, and no older than it saw. */
    private fun checkNewKeys() {
        if (entry.kind != LogEntryKind.MEMBER_ADDED && entry.kind != LogEntryKind.MEMBER_KEYS_REPLACED) return
        val userId = checkNotNull(entry.subjectUserId)
        val version = checkNotNull(entry.subjectKeyVersion)
        val newest = state.newestCommittedVersion(userId) ?: 0
        if (entry.kind == LogEntryKind.MEMBER_KEYS_REPLACED && version <= newest) refuse(LogRefusal.SUPERSEDED_KEYS)
        val held = keys.keys(userId, version)
        if (held == null || Messages.keysDigest(held) != entry.subjectKeys) refuse(LogRefusal.UNVERIFIED_KEYS)
        if (version < newest) refuse(LogRefusal.SUPERSEDED_KEYS)
    }

    /** Refuses a change of the author's own role with no role that would do, else one below [needed]. */
    private fun requireManager(needed: Role?) = requireRole(needed.takeUnless { entry.isAboutAuthor })

    /** Refuses the entry unless its author has the role; `null` when no role would do. */
    private fun requireRole(needed: Role?) {
        if (needed == null || authorRole?.includes(needed) != true) refuse(LogRefusal.NOT_AUTHORIZED, needed)
    }

    /** Refuses the entry. */
    private fun refuse(refusal: LogRefusal, neededRole: Role? = null): Nothing = throw LogViolation(refusal, entry.seq, neededRole)
}

/**
 * The weakest role that manages people of some roles: an admin or the owner, and stronger than each
 * (`PROTOCOL.md` §7.2).
 *
 * @param roles Roles to manage; `null` ones do not count.
 * @return The role; `null` when nobody manages one of them, as with an owner.
 */
internal fun managerOf(vararg roles: Role?): Role? = when (roles.filterNotNull().maxOrNull()) {
    Role.OWNER -> null
    Role.ADMIN -> Role.OWNER
    else -> Role.ADMIN
}
