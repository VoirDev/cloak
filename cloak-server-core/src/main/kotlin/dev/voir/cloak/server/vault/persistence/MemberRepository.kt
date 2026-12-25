package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.IdentitiesTable
import dev.voir.cloak.server.paging.KeysetCursor
import dev.voir.cloak.server.persistence.forChunks
import dev.voir.cloak.server.persistence.inChunks
import dev.voir.cloak.server.persistence.toByteString
import dev.voir.cloak.server.protocol.log.Membership
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultAcceptance
import dev.voir.cloak.server.vault.domain.VaultId
import org.jetbrains.exposed.v1.core.JoinType
import org.jetbrains.exposed.v1.core.Op
import org.jetbrains.exposed.v1.core.ResultRow
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.alias
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.count
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.greater
import org.jetbrains.exposed.v1.core.inList
import org.jetbrains.exposed.v1.core.isNotNull
import org.jetbrains.exposed.v1.core.isNull
import org.jetbrains.exposed.v1.core.less
import org.jetbrains.exposed.v1.core.neq
import org.jetbrains.exposed.v1.core.or
import org.jetbrains.exposed.v1.jdbc.batchUpsert
import org.jetbrains.exposed.v1.jdbc.deleteWhere
import org.jetbrains.exposed.v1.jdbc.select
import org.jetbrains.exposed.v1.jdbc.selectAll

/** Reads and writes `vault_members`. Every function runs in the caller's transaction. */
internal object MemberRepository {
    /**
     * Reads named members.
     *
     * @param members Vaults with a user each.
     * @return The memberships that exist.
     */
    fun find(members: Collection<Pair<VaultId, UserId>>): List<MemberRow> =
        members.inChunks { chunk ->
            VaultMembersTable.selectAll()
                .where { (VaultMembersTable.vaultId to VaultMembersTable.userId) inList chunk.map { it.first.value to it.second.value } }
                .map(::toMember)
        }

    /**
     * Reads every member of vaults.
     *
     * @param vaultIds The vaults.
     * @return Their members.
     */
    fun all(vaultIds: Collection<VaultId>): List<MemberRow> =
        vaultIds.inChunks { chunk ->
            VaultMembersTable.selectAll().where { VaultMembersTable.vaultId inList chunk.map(VaultId::value) }.map(::toMember)
        }

    /**
     * Reads one user's memberships in some vaults.
     *
     * @param userId The user.
     * @param vaultIds The vaults.
     * @return The memberships that exist, by vault.
     */
    fun memberships(userId: UserId, vaultIds: Collection<VaultId>): Map<VaultId, MemberRow> =
        find(vaultIds.map { it to userId }).associateBy(MemberRow::vaultId)

    /**
     * Reads vaults with one user's membership, both in one statement: whoever is removed in between
     * never sees a head after their removal.
     *
     * @param userId The user.
     * @param vaultIds The vaults.
     * @return Those they are a member of, deleted ones included.
     */
    fun vaults(userId: UserId, vaultIds: Collection<VaultId>): List<Pair<VaultRow, MemberRow>> =
        vaultIds.inChunks { chunk ->
            VaultMembersTable
                .join(VaultsTable, JoinType.INNER, VaultMembersTable.vaultId, VaultsTable.id)
                .select(VaultsTable.columns + VaultMembersTable.columns)
                .where { (VaultMembersTable.userId eq userId.value) and (VaultMembersTable.vaultId inList chunk.map(VaultId::value)) }
                .map { VaultRepository.toVault(it) to toMember(it) }
        }

    /**
     * Every vault a user is a member of, deleted ones included.
     *
     * @param userId The user.
     * @return The user's memberships.
     */
    fun ofUser(userId: UserId): List<MemberRow> =
        VaultMembersTable.selectAll().where { VaultMembersTable.userId eq userId.value }.map(::toMember)

    /**
     * Counts the vaults a user has accepted that are not deleted (`PROTOCOL.md` §13).
     *
     * @param userId The user.
     * @return The count.
     */
    fun countAccepted(userId: UserId): Long =
        (VaultMembersTable innerJoin VaultsTable)
            .select(VaultMembersTable.vaultId)
            .where { (VaultMembersTable.userId eq userId.value) and isAccepted and VaultsTable.deletedAt.isNull() }
            .count()

    /**
     * Counts the active invitations some people hold in other vaults (`PROTOCOL.md` §12.4): not accepted
     * and naming the person's current keys.
     *
     * @param userIds The people.
     * @param except A vault not to count.
     * @return The counts by person and by who invited them.
     */
    fun activeInvitations(userIds: Collection<UserId>, except: VaultId): Map<UserId, Map<UserId, Long>> {
        val invitations = VaultMembersTable.vaultId.count()
        return userIds.inChunks { chunk ->
            VaultMembersTable
                .join(VaultsTable, JoinType.INNER, VaultMembersTable.vaultId, VaultsTable.id)
                .join(IdentitiesTable, JoinType.INNER, VaultMembersTable.userId, IdentitiesTable.userId)
                .select(VaultMembersTable.userId, VaultMembersTable.addedByUserId, invitations)
                .where {
                    (VaultMembersTable.userId inList chunk.map(UserId::value)) and (VaultMembersTable.vaultId neq except.value) and
                        isInvited and VaultsTable.deletedAt.isNull()
                }
                .groupBy(VaultMembersTable.userId, VaultMembersTable.addedByUserId)
                .map { Triple(UserId(it[VaultMembersTable.userId]), UserId(checkNotNull(it[VaultMembersTable.addedByUserId])), it[invitations]) }
        }.groupBy { it.first }.mapValues { (_, rows) -> rows.associate { it.second to it.third } }
    }

    /**
     * Counts the members of a vault, invited ones included.
     *
     * @param vaultId The vault.
     * @return The count.
     */
    fun count(vaultId: VaultId): Int =
        VaultMembersTable.select(VaultMembersTable.userId).where { VaultMembersTable.vaultId eq vaultId.value }.count().toInt()

    /**
     * The members of vaults who have not accepted them yet, not even with keys they replaced since.
     *
     * @param vaultIds The vaults.
     * @return Those members, by vault.
     */
    fun unaccepted(vaultIds: Collection<VaultId>): Map<VaultId, List<UserId>> =
        vaultIds.inChunks { chunk ->
            VaultMembersTable
                .select(VaultMembersTable.vaultId, VaultMembersTable.userId)
                .where { (VaultMembersTable.vaultId inList chunk.map(VaultId::value)) and VaultMembersTable.acceptanceKeyVersion.isNull() }
                .orderBy(VaultMembersTable.userId to SortOrder.ASC)
                .map { VaultId(it[VaultMembersTable.vaultId]) to UserId(it[VaultMembersTable.userId]) }
        }.groupBy({ it.first }, { it.second })

    /**
     * The vaults, among a user's, with another member who is not deleted.
     *
     * @param userId The user.
     * @return Those vaults.
     */
    fun withOtherLivingMembers(userId: UserId): Set<VaultId> {
        val others = VaultMembersTable.alias("others")
        return VaultMembersTable
            .join(others, JoinType.INNER, VaultMembersTable.vaultId, others[VaultMembersTable.vaultId])
            .join(IdentitiesTable, JoinType.INNER, others[VaultMembersTable.userId], IdentitiesTable.userId)
            .select(VaultMembersTable.vaultId)
            .withDistinct()
            .where {
                (VaultMembersTable.userId eq userId.value) and (others[VaultMembersTable.userId] neq userId.value) and
                    IdentitiesTable.deletedAt.isNull()
            }
            .mapTo(HashSet()) { VaultId(it[VaultMembersTable.vaultId]) }
    }

    /**
     * Stores new memberships and what changed of others. A vault never has two owners, so whoever
     * stops being one is stored before whoever becomes one.
     *
     * @param rows The memberships, whole.
     */
    fun save(rows: Collection<MemberRow>) {
        VaultMembersTable.batchUpsert(
            rows.sortedBy { it.membership.role },
            VaultMembersTable.vaultId,
            VaultMembersTable.userId,
            shouldReturnGeneratedValues = false,
        ) { row ->
            this[VaultMembersTable.vaultId] = row.vaultId.value
            this[VaultMembersTable.userId] = row.userId.value
            this[VaultMembersTable.role] = row.membership.role.code
            this[VaultMembersTable.userKeyVersion] = row.membership.userKeyVersion
            this[VaultMembersTable.keysDigest] = row.membership.keysDigest.toByteArray()
            this[VaultMembersTable.addedByUserId] = row.addedByUserId?.value
            this[VaultMembersTable.acceptanceLogSeq] = row.acceptance?.logSeq
            this[VaultMembersTable.acceptanceKeyVersion] = row.acceptance?.keyVersion
            this[VaultMembersTable.acceptanceSignature] = row.acceptance?.signature?.toByteArray()
            this[VaultMembersTable.acceptedAt] = row.acceptance?.acceptedAt
        }
    }

    /**
     * Ends memberships, with the envelopes sealed to the members.
     *
     * @param members Vaults with a user each.
     */
    fun delete(members: Collection<Pair<VaultId, UserId>>) {
        members.forChunks { chunk ->
            VaultMembersTable.deleteWhere {
                (VaultMembersTable.vaultId to VaultMembersTable.userId) inList chunk.map { it.first.value to it.second.value }
            }
        }
    }

    /**
     * One page of a user's vaults, newest first: those they accepted, or their active invitations,
     * without deleted ones (`PROTOCOL.md` §12.4).
     *
     * @param userId The user.
     * @param pending Whether to list the invitations.
     * @param after Position after which to go on.
     * @param limit Most vaults.
     * @return Vaults with the user's membership.
     */
    fun page(userId: UserId, pending: Boolean, after: KeysetCursor?, limit: Int): List<Pair<VaultRow, MemberRow>> =
        VaultMembersTable
            .join(VaultsTable, JoinType.INNER, VaultMembersTable.vaultId, VaultsTable.id)
            .join(IdentitiesTable, JoinType.INNER, VaultMembersTable.userId, IdentitiesTable.userId)
            .select(VaultsTable.columns + VaultMembersTable.columns)
            .where { (VaultMembersTable.userId eq userId.value) and VaultsTable.deletedAt.isNull() and (if (pending) isInvited else isAccepted) and past(after) }
            .orderBy(VaultsTable.createdAt to SortOrder.DESC, VaultsTable.id to SortOrder.ASC)
            .limit(limit)
            .map { VaultRepository.toVault(it) to toMember(it) }

    /** They accepted the vault, with keys they may have replaced since. */
    private val isAccepted: Op<Boolean> get() = VaultMembersTable.acceptanceLogSeq.isNotNull()

    /** They hold an active invitation; joined with their identity. */
    private val isInvited: Op<Boolean>
        get() = VaultMembersTable.acceptanceLogSeq.isNull() and (VaultMembersTable.userKeyVersion eq IdentitiesTable.keyVersion)

    /** Behind a position of the listing. */
    private fun past(after: KeysetCursor?): Op<Boolean> =
        if (after == null) {
            Op.TRUE
        } else {
            (VaultsTable.createdAt less after.createdAt) or
                ((VaultsTable.createdAt eq after.createdAt) and (VaultsTable.id greater after.id))
        }

    /** Reads a membership from a row with every column of `vault_members`. */
    private fun toMember(row: ResultRow): MemberRow =
        MemberRow(
            vaultId = VaultId(row[VaultMembersTable.vaultId]),
            userId = UserId(row[VaultMembersTable.userId]),
            membership = Membership(
                role = Role.fromCode(row[VaultMembersTable.role]),
                userKeyVersion = row[VaultMembersTable.userKeyVersion],
                keysDigest = row[VaultMembersTable.keysDigest].toByteString(),
            ),
            addedByUserId = row[VaultMembersTable.addedByUserId]?.let(::UserId),
            acceptance = row[VaultMembersTable.acceptanceLogSeq]?.let { logSeq ->
                VaultAcceptance(
                    logSeq = logSeq,
                    keyVersion = checkNotNull(row[VaultMembersTable.acceptanceKeyVersion]),
                    signature = checkNotNull(row[VaultMembersTable.acceptanceSignature]).toByteString(),
                    acceptedAt = checkNotNull(row[VaultMembersTable.acceptedAt]),
                )
            },
        )
}
