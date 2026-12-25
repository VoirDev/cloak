package dev.voir.cloak.server.protocol.log

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import kotlinx.io.bytestring.ByteString

/**
 * What a vault's log establishes, changed by each entry [VaultLogReader] appends. After an entry was
 * refused the state is of no use any more: the request that carried it ends with it.
 *
 * @property vaultId The vault.
 * @property vaultKind Personal or shared; `null` before `vault_created`.
 * @property seq `seq` of the last entry; 0 for a vault being created.
 * @property headHash `entryHash` of the last entry; `null` for a vault being created.
 * @property keyVersion Vault key version; 0 for a vault being created.
 * @property deleted Whether the owner deleted the vault (§12.3).
 * @property committedBefore The newest key version the log committed for a user before this state,
 *   also when they are no member now; `null` when it never did.
 */
internal class LogState(
    /** The vault. */
    val vaultId: VaultId,
    vaultKind: VaultKind? = null,
    seq: Long = 0,
    headHash: ByteString? = null,
    keyVersion: Int = 0,
    members: Map<UserId, Membership> = emptyMap(),
    deleted: Boolean = false,
    /** The newest key version committed for a user before. */
    private val committedBefore: (UserId) -> Int? = { null },
) {
    /** Personal or shared. */
    var vaultKind: VaultKind? = vaultKind
        private set

    /** `seq` of the last entry. */
    var seq: Long = seq
        private set

    /** `entryHash` of the last entry. */
    var headHash: ByteString? = headHash
        private set

    /** Vault key version. */
    var keyVersion: Int = keyVersion
        private set

    /** Whether the owner deleted the vault. */
    var deleted: Boolean = deleted
        private set

    /** Members by user, kept current by [apply]. */
    private val currentMembers = members.toMutableMap()

    /** Key versions committed since this state began, the newest per user. */
    private val committedSince = HashMap<UserId, Int>()

    /** Members by user. */
    val members: Map<UserId, Membership> get() = currentMembers

    /**
     * The newest key version the log ever committed for a user.
     *
     * @param userId User.
     * @return The version, or `null`.
     */
    fun newestCommittedVersion(userId: UserId): Int? = committedSince[userId] ?: committedBefore(userId)

    /**
     * Moves the state behind an entry that holds.
     *
     * @param entry The entry.
     * @param entryHash Its hash.
     */
    fun apply(entry: LogFields, entryHash: ByteString) {
        val subject = entry.subjectUserId
        when (entry.kind) {
            LogEntryKind.VAULT_CREATED -> {
                vaultKind = entry.vaultKind
                commit(entry, Role.OWNER)
            }
            LogEntryKind.MEMBER_ADDED -> commit(entry, checkNotNull(entry.role))
            LogEntryKind.MEMBER_ROLE_SET -> change(subject) { it.copy(role = checkNotNull(entry.role)) }
            LogEntryKind.MEMBER_REMOVED -> currentMembers -= checkNotNull(subject)
            LogEntryKind.MEMBER_KEYS_REPLACED -> {
                commit(entry, currentMembers.getValue(entry.authorUserId).role)
            }
            LogEntryKind.KEY_ROTATED -> Unit
            LogEntryKind.OWNERSHIP_TRANSFERRED -> {
                change(entry.authorUserId) { it.copy(role = Role.ADMIN) }
                change(subject) { it.copy(role = Role.OWNER) }
            }
            LogEntryKind.VAULT_DELETED -> deleted = true
        }
        keyVersion = entry.keyVersion
        seq = entry.seq
        headHash = entryHash
    }

    /** Commits the subject's keys of an entry, with a role. */
    private fun commit(entry: LogFields, role: Role) {
        val subject = checkNotNull(entry.subjectUserId)
        val version = checkNotNull(entry.subjectKeyVersion)
        currentMembers[subject] = Membership(role, version, checkNotNull(entry.subjectKeys))
        committedSince[subject] = version
    }

    /** Changes a member. */
    private fun change(userId: UserId?, change: (Membership) -> Membership) {
        val member = checkNotNull(userId)
        currentMembers[member] = change(currentMembers.getValue(member))
    }
}
