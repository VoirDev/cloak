package dev.voir.cloak.server.vault

import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.IdentityRepository
import dev.voir.cloak.server.vault.domain.Vault
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.persistence.EnvelopeRepository
import dev.voir.cloak.server.vault.persistence.MemberRepository
import dev.voir.cloak.server.vault.persistence.MemberRow
import dev.voir.cloak.server.vault.persistence.VaultRow

/**
 * How reads reach vaults, without locking them. A vault the caller cannot see answers `not_found`,
 * never `403`.
 *
 * @property caller The user who reads.
 */
internal class VaultReads(private val caller: UserId) {
    /** The caller's current key version; 0 for whoever has no identity, and so no vault either. */
    private val keyVersion: Int = IdentityRepository.account(caller)?.keyVersion ?: 0

    /**
     * Reads vaults as the caller sees them. A deleted vault's view and log stay readable to its members
     * (`PROTOCOL.md` §12.3).
     *
     * @param vaultIds The vaults.
     * @return Those they are a member of, without invitations that ended, with their membership.
     */
    fun visible(vaultIds: Collection<VaultId>): Map<VaultId, Pair<VaultRow, MemberRow>> =
        MemberRepository.vaults(caller, vaultIds).filter { (_, member) -> !member.invitationEnded(keyVersion) }
            .associateBy { (vault, _) -> vault.id }

    /**
     * Reads one vault that is not deleted.
     *
     * @param vaultId The vault.
     * @return The vault and the caller's membership.
     * @throws CloakException `not_found` when it is not visible to them or was deleted.
     */
    fun undeleted(vaultId: VaultId): Pair<VaultRow, MemberRow> =
        visible(listOf(vaultId))[vaultId]?.takeUnless { (vault, _) -> vault.isDeleted } ?: throw CloakException.notFound("vault")

    /**
     * Reads one vault whose content the caller may read: they accepted it, be it with keys they replaced
     * since (`PROTOCOL.md` §12.4).
     *
     * @param vaultId The vault.
     * @return The vault.
     * @throws CloakException `not_found`, or `not_accepted` while they hold an invitation.
     */
    fun readable(vaultId: VaultId): VaultRow {
        val (vault, member) = undeleted(vaultId)
        if (member.acceptance == null) throw CloakException.notAccepted()
        return vault
    }

    /**
     * Describes vaults to the caller.
     *
     * @param vaults The vaults with their membership.
     * @return The views in the same order.
     */
    fun views(vaults: List<Pair<VaultRow, MemberRow>>): List<Vault> {
        val envelopes = EnvelopeRepository.newest(caller, vaults.associate { (vault, _) -> vault.id to vault.keyVersion })
        val unaccepted = MemberRepository.unaccepted(vaults.map { (vault, _) -> vault.id })
        return vaults.map { (vault, member) ->
            val envelope = envelopes[vault.id]
            Vault(
                id = vault.id,
                kind = vault.kind,
                role = member.membership.role,
                keyVersion = vault.keyVersion,
                keyEnvelope = envelope?.keyEnvelope,
                envelopeUserKeyVersion = envelope?.userKeyVersion,
                logSeq = vault.logSeq,
                logHeadHash = vault.logHeadHash,
                createdByUserId = vault.createdByUserId,
                createdAt = vault.createdAt,
                accepted = member.hasAccepted(keyVersion),
                acceptance = member.acceptance,
                addedByUserId = member.addedByUserId,
                unacceptedUserIds = unaccepted[vault.id].orEmpty(),
                deleted = vault.isDeleted,
            )
        }
    }
}
