package dev.voir.cloak.server.node.persistence

import dev.voir.cloak.server.identity.persistence.IdentityKeysTable
import dev.voir.cloak.server.persistence.SqlCondition
import dev.voir.cloak.server.vault.persistence.VaultsTable
import org.jetbrains.exposed.v1.core.ReferenceOption
import org.jetbrains.exposed.v1.core.Table
import org.jetbrains.exposed.v1.core.greaterEq
import org.jetbrains.exposed.v1.datetime.timestamp

/**
 * Relational schema of `cloak.node_ends`: the nodes that ended in a vault, for good, each by a
 * member's signed deletion or by the host's removal, which sets no signed field (`PROTOCOL.md` §8.5).
 */
internal object NodeEndsTable : Table("cloak.node_ends") {
    /** Vault the node was in; deleting it deletes its ends. */
    val vaultId = uuid("vault_id")
        .references(
            VaultsTable.id,
            onDelete = ReferenceOption.CASCADE,
            onUpdate = ReferenceOption.RESTRICT,
            fkName = "fk_node_ends__vault_id__vaults",
        )

    /** The node; its id is never free again. */
    val nodeId = uuid("node_id")

    /** Change number the end took in the vault. */
    val changeSeq = long("change_seq").check("ck_node_ends__change_seq") { it greaterEq 1L }

    /** Log head the writer cited. */
    val logSeq = long("log_seq").nullable()

    /** `entryHash` of that head. */
    val logHeadHash = binary("log_head_hash").nullable()

    /** Digest of the live sections the deletion ended. */
    val sectionsDigest = binary("sections_digest").nullable()

    /** Who deleted the node. */
    val writerUserId = uuid("writer_user_id").nullable()

    /** Their identity key version that signed. */
    val writerKeyVersion = integer("writer_key_version").nullable()

    /** Their signature. */
    val signature = binary("signature").nullable()

    /** Instant the node ended. */
    val endedAt = timestamp("ended_at")

    /** Primary key: a node ends once. */
    override val primaryKey: PrimaryKey = PrimaryKey(vaultId, nodeId, name = "pk_node_ends")

    init {
        foreignKey(
            writerUserId to IdentityKeysTable.userId,
            writerKeyVersion to IdentityKeysTable.keyVersion,
            onDelete = ReferenceOption.RESTRICT,
            onUpdate = ReferenceOption.RESTRICT,
            name = "fk_node_ends__writer_user_id_writer_key_version__identity_keys",
        )
        uniqueIndex("uq_node_ends__vault_id_change_seq", vaultId, changeSeq)
        index("ix_node_ends__writer_user_id_writer_key_version", false, writerUserId, writerKeyVersion)
        check("ck_node_ends__deletion") {
            SqlCondition(
                "(log_seq is null and log_head_hash is null and sections_digest is null and writer_user_id is null " +
                    "and writer_key_version is null and signature is null) or " +
                    "(log_seq is not null and log_head_hash is not null and sections_digest is not null and writer_user_id is not null " +
                    "and writer_key_version is not null and signature is not null and log_seq >= 1 " +
                    "and octet_length(log_head_hash) = 32 and octet_length(sections_digest) = 32 and octet_length(signature) = 65)",
            )
        }
    }
}
