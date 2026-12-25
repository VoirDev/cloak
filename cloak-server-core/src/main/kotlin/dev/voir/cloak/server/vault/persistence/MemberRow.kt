package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.protocol.log.Membership
import dev.voir.cloak.server.vault.domain.VaultAcceptance
import dev.voir.cloak.server.vault.domain.VaultId

/** A stored membership. */
internal data class MemberRow(
    /** The vault. */
    val vaultId: VaultId,
    /** The member. */
    val userId: UserId,
    /** Role and committed keys, as the log leaves them. */
    val membership: Membership,
    /** Who added them; `null` for the vault's creator. */
    val addedByUserId: UserId?,
    /** Their latest acceptance in this membership, also one signed with keys they replaced since; `null` for an invitation. */
    val acceptance: VaultAcceptance?,
) {
    /**
     * Whether they accepted the vault with their current keys (`PROTOCOL.md` §12.4).
     *
     * @param currentKeyVersion Their current key version.
     * @return Whether they did.
     */
    fun hasAccepted(currentKeyVersion: Int): Boolean = acceptance?.keyVersion == currentKeyVersion

    /**
     * Whether the invitation ended before they accepted: they replaced the keys it names
     * (`PROTOCOL.md` §12.4). The vault is then not found for them.
     *
     * @param currentKeyVersion Their current key version.
     * @return Whether it did.
     */
    fun invitationEnded(currentKeyVersion: Int): Boolean = acceptance == null && membership.userKeyVersion < currentKeyVersion
}
