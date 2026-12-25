package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.identity.persistence.IdentityKeysTable
import dev.voir.cloak.server.persistence.SqlCondition
import org.jetbrains.exposed.v1.core.ReferenceOption
import org.jetbrains.exposed.v1.core.Table

/**
 * Relational schema of `cloak.vault_envelopes`: every vault key sealed to a member
 * (`PROTOCOL.md` §6.3). An envelope is never replaced, and goes with the membership.
 */
internal object VaultEnvelopesTable : Table("cloak.vault_envelopes") {
    /** Vault. */
    val vaultId = uuid("vault_id")

    /** Vault key version the envelope holds. */
    val keyVersion = integer("key_version")

    /** Recipient. */
    val userId = uuid("user_id")

    /** The recipient's identity key version it is sealed to. */
    val userKeyVersion = integer("user_key_version")

    /** The sealed key; 81 bytes. */
    val keyEnvelope = binary("key_envelope")

    /** Primary key: one envelope per vault key version and recipient key version. */
    override val primaryKey: PrimaryKey = PrimaryKey(vaultId, keyVersion, userId, userKeyVersion, name = "pk_vault_envelopes")

    init {
        foreignKey(
            vaultId to VaultKeysTable.vaultId,
            keyVersion to VaultKeysTable.version,
            onDelete = ReferenceOption.CASCADE,
            onUpdate = ReferenceOption.RESTRICT,
            name = "fk_vault_envelopes__vault_id_key_version__vault_keys",
        )
        foreignKey(
            vaultId to VaultMembersTable.vaultId,
            userId to VaultMembersTable.userId,
            onDelete = ReferenceOption.CASCADE,
            onUpdate = ReferenceOption.RESTRICT,
            name = "fk_vault_envelopes__vault_id_user_id__vault_members",
        )
        foreignKey(
            userId to IdentityKeysTable.userId,
            userKeyVersion to IdentityKeysTable.keyVersion,
            onDelete = ReferenceOption.RESTRICT,
            onUpdate = ReferenceOption.RESTRICT,
            name = "fk_vault_envelopes__user_id_user_key_version__identity_keys",
        )
        index("ix_vault_envelopes__vault_id_user_id", false, vaultId, userId)
        index("ix_vault_envelopes__user_id_user_key_version", false, userId, userKeyVersion)
        check("ck_vault_envelopes__key_envelope_length") { SqlCondition("octet_length(key_envelope) = 81") }
    }
}
