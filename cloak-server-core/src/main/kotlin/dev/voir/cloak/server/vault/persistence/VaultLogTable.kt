package dev.voir.cloak.server.vault.persistence

import dev.voir.cloak.server.identity.persistence.IdentityKeysTable
import dev.voir.cloak.server.persistence.SqlCondition
import org.jetbrains.exposed.v1.core.ReferenceOption
import org.jetbrains.exposed.v1.core.Table
import org.jetbrains.exposed.v1.core.greaterEq
import org.jetbrains.exposed.v1.core.isNotNull
import org.jetbrains.exposed.v1.datetime.timestamp

/**
 * Relational schema of `cloak.vault_log`: the signed, hash-chained history of a vault
 * (`PROTOCOL.md` §7). Append-only. The subject is a plain id: removed members' entries remain.
 */
internal object VaultLogTable : Table("cloak.vault_log") {
    /** Vault; deleting it deletes its log. */
    val vaultId = uuid("vault_id")
        .references(
            VaultsTable.id,
            onDelete = ReferenceOption.CASCADE,
            onUpdate = ReferenceOption.RESTRICT,
            fkName = "fk_vault_log__vault_id__vaults",
        )

    /** Position in the log, from 1. */
    val seq = long("seq")

    /** Kind code. */
    val kind = varchar("kind", 32)

    /** Personal or shared, on `vault_created`. */
    val vaultKind = varchar("vault_kind", 16).nullable()

    /** User subject, if the kind has one. */
    val subjectUserId = uuid("subject_user_id").nullable()

    /** Role set, if the kind has one. */
    val role = varchar("role", 16).nullable()

    /** Vault key version once the entry applies. */
    val keyVersion = integer("key_version").check("ck_vault_log__key_version") { it greaterEq 1 }

    /** `keysDigest` of the subject's keys. */
    val subjectKeys = binary("subject_keys").nullable()

    /** The subject's identity key version. */
    val subjectKeyVersion = integer("subject_key_version").nullable()

    /** Commitment of the key version the entry creates. */
    val keyCommitment = binary("key_commitment").nullable()

    /** Merkle root over the vault's latest writes. */
    val checkpoint = binary("checkpoint").nullable()

    /** Number of leaves of the checkpoint; present exactly when [checkpoint] is. */
    val checkpointSize = integer("checkpoint_size").nullable()

    /** Author, who signed the entry. */
    val authorUserId = uuid("author_user_id")

    /** The author's identity key version that signed. */
    val authorKeyVersion = integer("author_key_version")

    /** Author's signature over the entry's canonical message. */
    val signature = binary("signature")

    /** The same message signed with the author's recovery signing key (`PROTOCOL.md` §7.1). */
    val confirmation = binary("confirmation").nullable()

    /** SHA-256 of the entry's canonical message; 32 bytes. */
    val entryHash = binary("entry_hash")

    /** Instant the entry was appended. */
    val createdAt = timestamp("created_at")

    /** Primary key: one entry per position of a vault's log. */
    override val primaryKey: PrimaryKey = PrimaryKey(vaultId, seq, name = "pk_vault_log")

    init {
        foreignKey(
            authorUserId to IdentityKeysTable.userId,
            authorKeyVersion to IdentityKeysTable.keyVersion,
            onDelete = ReferenceOption.RESTRICT,
            onUpdate = ReferenceOption.RESTRICT,
            name = "fk_vault_log__author_user_id_author_key_version__identity_keys",
        )
        index("ix_vault_log__author_user_id_author_key_version", false, authorUserId, authorKeyVersion)
        // What the log says about one person: when they joined and left, and the versions it committed.
        index("ix_vault_log__vault_id_subject_user_id_seq", false, vaultId, subjectUserId, seq) { subjectUserId.isNotNull() }
        check("ck_vault_log__role") { SqlCondition("role is null or role in ('owner', 'admin', 'editor', 'viewer')") }
        check("ck_vault_log__signature_length") { SqlCondition("octet_length(signature) = 65") }
        check("ck_vault_log__entry_hash_length") { SqlCondition("octet_length(entry_hash) = 32") }
        check("ck_vault_log__subject_keys_complete") {
            SqlCondition(
                "(subject_keys is null and subject_key_version is null) or " +
                    "(subject_keys is not null and subject_key_version is not null and " +
                    "octet_length(subject_keys) = 32 and subject_key_version >= 1)",
            )
        }
        check("ck_vault_log__key_commitment_length") {
            SqlCondition("key_commitment is null or octet_length(key_commitment) = 32")
        }
        check("ck_vault_log__checkpoint_length") { SqlCondition("checkpoint is null or octet_length(checkpoint) = 32") }
        check("ck_vault_log__checkpoint_size") {
            SqlCondition(
                "(checkpoint is null and checkpoint_size is null) or " +
                    "(checkpoint is not null and checkpoint_size is not null and checkpoint_size >= 0)",
            )
        }
        check("ck_vault_log__vault_kind") {
            SqlCondition(
                anyOf(
                    "kind = 'vault_created' and vault_kind is not null and vault_kind in ('personal', 'shared')",
                    "kind <> 'vault_created' and vault_kind is null",
                ),
            )
        }
        check("ck_vault_log__confirmation") {
            SqlCondition(
                anyOf(
                    "kind = 'ownership_transferred' and confirmation is not null and octet_length(confirmation) = 65",
                    "kind <> 'ownership_transferred' and confirmation is null",
                ),
            )
        }
        check("ck_vault_log__kind_shape") { SqlCondition(KIND_SHAPE) }
    }

    /** Which fields each kind sets; the same condition as the migration's check. */
    private val KIND_SHAPE: String
        get() = anyOf(
            "kind = 'vault_created' and seq = 1 and subject_user_id is not null and coalesce(role, '') = 'owner' and subject_keys is not null and key_commitment is not null and checkpoint is null",
            "kind in ('member_added', 'member_role_set') and seq > 1 and subject_user_id is not null and role is not null and subject_keys is not null and key_commitment is null and checkpoint is null",
            "kind in ('member_removed', 'member_keys_replaced', 'ownership_transferred') and seq > 1 and subject_user_id is not null and role is null and subject_keys is not null and key_commitment is null and checkpoint is null",
            "kind = 'key_rotated' and seq > 1 and subject_user_id is null and role is null and subject_keys is null and key_commitment is not null and checkpoint is not null",
            "kind = 'vault_deleted' and seq > 1 and subject_user_id is null and role is null and subject_keys is null and key_commitment is null and checkpoint is null",
        )

    /** Joins alternatives of a condition. */
    private fun anyOf(vararg alternatives: String): String = alternatives.joinToString(" or ") { "($it)" }
}
