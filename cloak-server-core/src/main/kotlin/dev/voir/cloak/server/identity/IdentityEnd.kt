package dev.voir.cloak.server.identity

import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.IdentityRepository
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.persistence.EnvelopeRepository
import dev.voir.cloak.server.vault.persistence.MemberRepository
import dev.voir.cloak.server.vault.persistence.MemberRow
import dev.voir.cloak.server.vault.persistence.VaultRepository
import kotlin.time.Instant

/**
 * How an identity ends, whether its user or the host ends it (`PROTOCOL.md` §5.7). Lock its row
 * exclusively first; creating one locks every vault it is a member of.
 */
internal class IdentityEnd(
    /** Whose identity ends. */
    private val userId: UserId,
) {
    /** The user's vaults that are not deleted. */
    private val livingVaults = VaultRepository.lock(MemberRepository.ofUser(userId).map(MemberRow::vaultId)).filterValues { !it.isDeleted }.keys

    /** The user's memberships, as they are once the vaults are locked. */
    private val memberships = MemberRepository.ofUser(userId)

    /** Their vaults with another member who is not deleted. */
    private val shared = MemberRepository.withOtherLivingMembers(userId)

    /** Vaults that would lose their owner with others in them. */
    private val ownedWithOthers = memberships.filter { it.isOwner && it.vaultId in livingVaults && it.vaultId in shared }.map(MemberRow::vaultId).toSet()

    /**
     * Ends it on the user's word.
     *
     * @param now The instant that counts.
     * @throws CloakException `identity_in_vaults` while they own a vault with another living member, or are
     *   a member of someone else's they accepted.
     */
    fun byUser(now: Instant) {
        val notLeft = memberships.filter { !it.isOwner && it.vaultId in livingVaults && it.acceptance != null }.map(MemberRow::vaultId)
        val inTheWay = ownedWithOthers + notLeft
        if (inTheWay.isNotEmpty()) {
            throw CloakException(
                CloakErrorCode.IDENTITY_IN_VAULTS,
                "${inTheWay.size} vaults with other members stand in the way of the deletion.",
                vaultIds = inTheWay.sortedBy(VaultId::value),
            )
        }
        VaultRepository.erase(memberships.filter { it.isOwner && it.vaultId !in shared }.map(MemberRow::vaultId), now)
        byHost(now)
    }

    /**
     * Ends it on the host's word. The vaults the user owns stay.
     *
     * @param now The instant that counts.
     */
    fun byHost(now: Instant) {
        EnvelopeRepository.deleteOf(userId)
        IdentityRepository.tombstone(userId, now)
    }

    /** Whether the user owns the vault. */
    private val MemberRow.isOwner: Boolean get() = membership.role == Role.OWNER
}
