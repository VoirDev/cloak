package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.persistence.SqlCondition
import org.jetbrains.exposed.v1.core.ReferenceOption
import org.jetbrains.exposed.v1.core.Table
import org.jetbrains.exposed.v1.core.greaterEq
import org.jetbrains.exposed.v1.datetime.timestamp

/**
 * Relational schema of `cloak.vault_keys`: every key version of a vault with its commitment and
 * the earlier key it wraps (`PROTOCOL.md` §6).
 */
internal object VaultKeysTable : Table("cloak.vault_keys") {
    /** Vault; deleting it deletes its keys. */
    val vaultId = uuid("vault_id")
        .references(
            VaultsTable.id,
            onDelete = ReferenceOption.CASCADE,
            onUpdate = ReferenceOption.RESTRICT,
            fkName = "fk_vault_keys__vault_id__vaults",
        )

    /** Key version, from 1. */
    val version = integer("version").check("ck_vault_keys__version") { it greaterEq 1 }

    /** Commitment from the signed entry that created the version; 32 bytes. */
    val keyCommitment = binary("key_commitment")

    /** The version whose key this one wraps; 0 for none. */
    val previousVersion = integer("previous_version")

    /** The key of [previousVersion] wrapped by this one; `null` when that is 0. */
    val previousWrappedKey = binary("previous_wrapped_key").nullable()

    /** Instant the version was created. */
    val createdAt = timestamp("created_at")

    /** Primary key. */
    override val primaryKey: PrimaryKey = PrimaryKey(vaultId, version, name = "pk_vault_keys")

    init {
        check("ck_vault_keys__key_commitment_length") { SqlCondition("octet_length(key_commitment) = 32") }
        check("ck_vault_keys__previous") {
            SqlCondition(
                "(previous_version = 0 and previous_wrapped_key is null) or " +
                    "(previous_version >= 1 and previous_version < version and previous_wrapped_key is not null " +
                    "and octet_length(previous_wrapped_key) = 73)",
            )
        }
    }
}
