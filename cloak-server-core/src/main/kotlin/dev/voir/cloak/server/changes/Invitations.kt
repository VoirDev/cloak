package dev.voir.cloak.server.changes

import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.persistence.MemberRepository

/**
 * The active invitations a request's subjects hold in other vaults (`PROTOCOL.md` §12.4). Nobody's
 * identity is locked for the count, so requests at the same moment may pass the limit by a few.
 *
 * @param invited The people the request invites.
 * @param vaultId The vault it invites them to, where each holds one invitation at most.
 */
internal class Invitations(
    invited: Collection<UserId>,
    vaultId: VaultId,
) {
    /** The counts by person and inviter. */
    private val elsewhere = MemberRepository.activeInvitations(invited, vaultId)

    /**
     * Refuses one more invitation than a person may hold, in all or from one inviter.
     *
     * @param userId The person.
     * @param inviter Who invites them.
     * @param pointer JSON Pointer of the entry.
     */
    fun requireRoom(userId: UserId, inviter: UserId, pointer: String) {
        val held = elsewhere[userId].orEmpty()
        Validation.require(
            held.values.sum() < Limits.MAX_INVITATIONS && (held[inviter] ?: 0) < Limits.MAX_INVITATIONS_PER_INVITER,
            pointer,
            "max_invitations",
            "The user holds as many invitations as a person may; they accept or decline some first.",
        )
    }
}
