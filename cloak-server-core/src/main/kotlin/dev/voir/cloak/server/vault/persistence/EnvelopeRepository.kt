package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.persistence.inChunks
import dev.voir.cloak.server.persistence.toByteString
import dev.voir.cloak.server.vault.domain.ReceivedEnvelope
import dev.voir.cloak.server.vault.domain.VaultId
import org.jetbrains.exposed.v1.core.ResultRow
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.between
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.inList
import org.jetbrains.exposed.v1.jdbc.batchInsert
import org.jetbrains.exposed.v1.jdbc.deleteWhere
import org.jetbrains.exposed.v1.jdbc.selectAll

/** Reads and writes `vault_envelopes`. Every function runs in the caller's transaction. */
internal object EnvelopeRepository {
    /**
     * An envelope to store.
     *
     * @property vaultId The vault.
     * @property userId The recipient.
     * @property keyVersion The vault key version it holds.
     * @property envelope The sealed key.
     */
    data class NewEnvelope(
        /** The vault. */
        val vaultId: VaultId,
        /** The recipient. */
        val userId: UserId,
        /** The vault key version it holds. */
        val keyVersion: Int,
        /** The sealed key. */
        val envelope: ReceivedEnvelope,
    )

    /**
     * Stores new envelopes; one never takes the place of another (`PROTOCOL.md` §6.3).
     *
     * @param envelopes The envelopes.
     */
    fun insert(envelopes: Collection<NewEnvelope>) {
        VaultEnvelopesTable.batchInsert(envelopes, shouldReturnGeneratedValues = false) { new ->
            this[VaultEnvelopesTable.vaultId] = new.vaultId.value
            this[VaultEnvelopesTable.userId] = new.userId.value
            this[VaultEnvelopesTable.keyVersion] = new.keyVersion
            this[VaultEnvelopesTable.userKeyVersion] = new.envelope.userKeyVersion
            this[VaultEnvelopesTable.keyEnvelope] = new.envelope.keyEnvelope.toByteArray()
        }
    }

    /**
     * The envelopes a user has for one key version of each of some vaults, the one sealed to their
     * newest keys.
     *
     * @param userId The user.
     * @param versions The key version to look for, by vault.
     * @return The envelopes that exist, by vault.
     */
    fun newest(userId: UserId, versions: Map<VaultId, Int>): Map<VaultId, ReceivedEnvelope> =
        versions.entries.inChunks { chunk ->
            VaultEnvelopesTable.selectAll()
                .where {
                    (VaultEnvelopesTable.userId eq userId.value) and
                        ((VaultEnvelopesTable.vaultId to VaultEnvelopesTable.keyVersion) inList chunk.map { it.key.value to it.value })
                }
                .map { VaultId(it[VaultEnvelopesTable.vaultId]) to it.toEnvelope() }
        }.groupBy({ it.first }, { it.second }).mapValues { (_, envelopes) -> envelopes.maxBy(ReceivedEnvelope::userKeyVersion) }

    /**
     * Every envelope a user received for a range of a vault's key versions.
     *
     * @param vaultId The vault.
     * @param userId The user.
     * @param versions The key versions.
     * @return The envelopes by key version, those sealed to their oldest keys first.
     */
    fun received(vaultId: VaultId, userId: UserId, versions: IntRange): Map<Int, List<ReceivedEnvelope>> =
        VaultEnvelopesTable.selectAll()
            .where {
                (VaultEnvelopesTable.vaultId eq vaultId.value) and (VaultEnvelopesTable.userId eq userId.value) and
                    VaultEnvelopesTable.keyVersion.between(versions.first, versions.last)
            }
            .orderBy(VaultEnvelopesTable.userKeyVersion to SortOrder.ASC)
            .groupBy({ it[VaultEnvelopesTable.keyVersion] }, { it.toEnvelope() })

    /**
     * Deletes every envelope sealed to a user.
     *
     * @param userId The user.
     */
    fun deleteOf(userId: UserId) {
        VaultEnvelopesTable.deleteWhere { VaultEnvelopesTable.userId eq userId.value }
    }

    /** Reads an envelope. */
    private fun ResultRow.toEnvelope(): ReceivedEnvelope =
        ReceivedEnvelope(
            userKeyVersion = this[VaultEnvelopesTable.userKeyVersion],
            keyEnvelope = this[VaultEnvelopesTable.keyEnvelope].toByteString(),
        )
}
