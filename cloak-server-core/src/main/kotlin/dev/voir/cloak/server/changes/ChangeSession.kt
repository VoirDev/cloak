package dev.voir.cloak.server.changes

import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.identity.KnownKeys
import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.Account
import dev.voir.cloak.server.identity.persistence.IdentityRepository
import dev.voir.cloak.server.persistence.EventRecorder
import dev.voir.cloak.server.vault.domain.VaultId
import kotlin.time.Instant

/**
 * One request that changes a vault, in its transaction: who makes it, when, and what it reads about the
 * people it names.
 *
 * @property account The caller, locked.
 * @property now The instant every row of the request gets.
 * @property events Where to record events.
 * @param vaultId The vault.
 * @param changes What the request changes there.
 * @param members The members loaded for it.
 */
internal class ChangeSession(
    val account: Account,
    val now: Instant,
    val events: EventRecorder,
    vaultId: VaultId,
    changes: List<CloakChange>,
    members: Collection<UserId>,
) {
    /** The user making the request. */
    val caller: UserId = account.userId

    /** The key versions the request names: the caller's current one, and those of the people it adds. */
    val keys: KnownKeys = KnownKeys(
        changes.filterIsInstance<CloakChange.AddMember>().mapNotNull { change ->
            change.log.subjectKeyVersion?.let { version -> change.subject?.let { it to version } }
        } + (caller to account.keyVersion),
    )

    /** The keys that sign the request. */
    val callerKeys: PublicKeys = checkNotNull(keys.keys(caller, account.keyVersion)) { "The current key version is missing" }

    /** The accounts of the loaded members and of everyone the changes are about. */
    private val accounts: Map<UserId, Account> = IdentityRepository.accounts((members + changes.mapNotNull { it.subject }).toSet())

    /** The invitations of the people the request invites. */
    val invitations: Invitations = Invitations(
        changes.filterIsInstance<CloakChange.AddMember>().mapNotNull { it.subject }.distinct(),
        vaultId,
    )

    /**
     * The account of a member, or of a person a change is about.
     *
     * @param userId The person.
     * @return The account, or `null` when they never registered.
     */
    fun accountOf(userId: UserId): Account? = accounts[userId]
}
