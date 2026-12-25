package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.persistence.toByteString
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKey
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.greater
import org.jetbrains.exposed.v1.jdbc.batchInsert
import org.jetbrains.exposed.v1.jdbc.selectAll

/** Reads and writes `vault_keys`, append-only. Every function runs in the caller's transaction. */
internal object VaultKeyRepository {
    /**
     * A key version to store.
     *
     * @property vaultId The vault.
     * @property version The key version.
     * @property previousVersion The earlier version it carries; 0 for none.
     * @property previousWrappedKey That key wrapped by this one.
     * @property commitment Its signed commitment.
     * @property createdAt Creation instant.
     */
    data class NewKey(
        /** The vault. */
        val vaultId: VaultId,
        /** The key version. */
        val version: Int,
        /** The earlier version it carries. */
        val previousVersion: Int,
        /** That key wrapped by this one. */
        val previousWrappedKey: ByteString?,
        /** Its signed commitment. */
        val commitment: ByteString,
        /** Creation instant. */
        val createdAt: Instant,
    )

    /**
     * Stores new key versions.
     *
     * @param keys The key versions.
     */
    fun insert(keys: Collection<NewKey>) {
        VaultKeysTable.batchInsert(keys, shouldReturnGeneratedValues = false) { new ->
            this[VaultKeysTable.vaultId] = new.vaultId.value
            this[VaultKeysTable.version] = new.version
            this[VaultKeysTable.keyCommitment] = new.commitment.toByteArray()
            this[VaultKeysTable.previousVersion] = new.previousVersion
            this[VaultKeysTable.previousWrappedKey] = new.previousWrappedKey?.toByteArray()
            this[VaultKeysTable.createdAt] = new.createdAt
        }
    }

    /**
     * One page of a vault's key versions as one user sees them, oldest first.
     *
     * @param vaultId The vault.
     * @param reader The user, whose envelopes each version comes with.
     * @param after Only versions after this one.
     * @param limit Most versions.
     * @return The key versions.
     */
    fun page(vaultId: VaultId, reader: UserId, after: Int, limit: Int): List<VaultKey> {
        val envelopes = EnvelopeRepository.received(vaultId, reader, after + 1..after + limit)
        return VaultKeysTable.selectAll()
            .where { (VaultKeysTable.vaultId eq vaultId.value) and (VaultKeysTable.version greater after) }
            .orderBy(VaultKeysTable.version to SortOrder.ASC)
            .limit(limit)
            .map {
                val version = it[VaultKeysTable.version]
                VaultKey(
                    version = version,
                    previousVersion = it[VaultKeysTable.previousVersion],
                    previousWrappedKey = it[VaultKeysTable.previousWrappedKey]?.toByteString(),
                    envelopes = envelopes[version].orEmpty(),
                    createdAt = it[VaultKeysTable.createdAt],
                )
            }
    }
}
