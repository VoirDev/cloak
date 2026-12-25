package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.identity.persistence.IdentityKeysTable
import dev.voir.cloak.server.persistence.SqlCondition
import org.jetbrains.exposed.v1.core.ReferenceOption
import org.jetbrains.exposed.v1.core.Table
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.datetime.timestamp

/**
 * Relational schema of `cloak.vault_members`: members with their role, committed key version and
 * their own signed acceptance of the vault.
 */
internal object VaultMembersTable : Table("cloak.vault_members") {
    /** Vault; deleting it deletes its members. */
    val vaultId = uuid("vault_id")
        .references(
            VaultsTable.id,
            onDelete = ReferenceOption.CASCADE,
            onUpdate = ReferenceOption.RESTRICT,
            fkName = "fk_vault_members__vault_id__vaults",
        )

    /** Member. */
    val userId = uuid("user_id")

    /** Role: owner, admin, editor or viewer. */
    val role = varchar("role", 16)

    /** Committed identity key version; only it carries the member's rights. */
    val userKeyVersion = integer("user_key_version")

    /** `keysDigest` of the committed version, as the log committed it. */
    val keysDigest = binary("keys_digest")

    /** Who added the member, per the log; `null` for the vault's creator. */
    val addedByUserId = uuid("added_by_user_id").nullable()

    /**
     * The head the member's own `vaultAcceptance` names (`PROTOCOL.md` §9), the latest of this
     * membership; `null` for an invitation they have not accepted.
     */
    val acceptanceLogSeq = long("acceptance_log_seq").nullable()

    /** The member's key version that signed it; `null` with [acceptanceLogSeq]. */
    val acceptanceKeyVersion = integer("acceptance_key_version").nullable()

    /** Its signature, the latest they sent; `null` with [acceptanceLogSeq]. */
    val acceptanceSignature = binary("acceptance_signature").nullable()

    /** Instant it was stored; `null` with [acceptanceLogSeq]. */
    val acceptedAt = timestamp("accepted_at").nullable()

    /** Primary key: one membership per vault and user. */
    override val primaryKey: PrimaryKey = PrimaryKey(vaultId, userId, name = "pk_vault_members")

    init {
        foreignKey(
            userId to IdentityKeysTable.userId,
            userKeyVersion to IdentityKeysTable.keyVersion,
            onDelete = ReferenceOption.RESTRICT,
            onUpdate = ReferenceOption.RESTRICT,
            name = "fk_vault_members__user_id_user_key_version__identity_keys",
        )
        index("ix_vault_members__user_id_user_key_version", false, userId, userKeyVersion)
        uniqueIndex("uq_vault_members__vault_id__owner", vaultId, filterCondition = { role eq "owner" })
        check("ck_vault_members__role") { SqlCondition("role in ('owner', 'admin', 'editor', 'viewer')") }
        check("ck_vault_members__keys_digest_length") { SqlCondition("octet_length(keys_digest) = 32") }
        check("ck_vault_members__acceptance_complete") {
            SqlCondition(
                "(acceptance_log_seq is null and acceptance_key_version is null and acceptance_signature is null and accepted_at is null) or " +
                    "(acceptance_log_seq is not null and acceptance_key_version is not null and acceptance_signature is not null " +
                    "and accepted_at is not null and acceptance_log_seq >= 1 and acceptance_key_version >= 1 " +
                    "and octet_length(acceptance_signature) = 65)",
            )
        }
    }
}
