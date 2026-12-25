package dev.voir.cloak.server.persistence

import dev.voir.cloak.server.testing.TestPostgres
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import org.junit.jupiter.api.TestInstance
import java.sql.Connection
import java.sql.SQLException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Checks that every named constraint of the `cloak` schema rejects the row it exists for. Each
 * case inserts one valid row with a single column changed, inside a transaction that is rolled
 * back, against rows seeded once.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class CloakSchemaConstraintsTest {
    @BeforeAll
    fun seed() {
        TestPostgres.freshDataSource()
        inTransaction(commit = true) { connection ->
            connection.run(identity(ALICE))
            connection.run(identityKey(ALICE, 1, signingByte = "a1"))
            connection.run(identity(BOB))
            connection.run(identityKey(BOB, 1, signingByte = "b1"))
            connection.run(vault(VAULT))
            connection.run(vault(OTHER_VAULT_LOG))
            connection.run(vaultKey(VAULT, 1))
            connection.run(member(VAULT, ALICE))
            connection.run(log(VAULT, 1))
            connection.run(log(VAULT, 9, *ROLE_SET))
            connection.run(section(VAULT, "general"))
            connection.run(checkpointLeaf(VAULT, 1))
            connection.run(envelope(VAULT, ALICE))
            connection.run(nodeEnd(VAULT, 5))
        }
    }

    @Test
    fun `valid rows of every table insert`() {
        inTransaction { connection ->
            connection.run(identity(CAROL))
            connection.run(identityKey(CAROL, 1, signingByte = "c1"))
            connection.run(identityKey(ALICE, 2, signingByte = "a2"))
            connection.run(vaultKey(VAULT, 2))
            connection.run(member(VAULT, BOB, "role" to "'viewer'", *INVITED))
            connection.run(envelope(VAULT, BOB))
            connection.run(envelope(VAULT, BOB, "key_version" to "2"))
            connection.run(vaultKey(VAULT, 3, "previous_version" to "1"))
            connection.run(vaultKey(VAULT, 4, "previous_version" to "0", "previous_wrapped_key" to "null"))
            connection.run(log(VAULT, 2, *ROLE_SET))
            connection.run(checkpointLeaf(VAULT, 2, "section_name" to "'other'"))
            connection.run(checkpointLeaf(VAULT, 1, "section_name" to "'third'", "until_seq" to "2"))
            connection.run(checkpointLeaf(VAULT, 2, "section_name" to "'third'"))
            connection.run(identity(CAROL.replace("2a", "3b"), *DELETED))
            connection.run(section(VAULT, "billing", *SECTION_DELETED, "data_version" to "2", "previous_write_hash" to bytes(32), "change_seq" to "2"))
            connection.run(nodeEnd(VAULT, 6, "node_id" to "'$OTHER_NODE'", *BY_HOST))
            connection.run(log(VAULT, 4, *ADDED))
            connection.run(log(VAULT, 6, "kind" to "'member_removed'", "role" to "null"))
            connection.run(log(VAULT, 7, "kind" to "'member_keys_replaced'", "role" to "null"))
            connection.run(log(VAULT, 10, "kind" to "'ownership_transferred'", "role" to "null", "confirmation" to bytes(65)))
            connection.run(log(VAULT, 11, *ROTATED))
            connection.run(log(VAULT, 12, "kind" to "'vault_deleted'", *NO_SUBJECT))
            connection.run("update cloak.vaults set deleted_at = $NOW where id = '$VAULT'")
        }
    }

    @TestFactory
    fun `each constraint rejects its invalid row`(): List<DynamicTest> = listOf(
        "pk_identities" to identity(ALICE),
        "uq_identities__host_user_id" to identity(CAROL, "host_user_id" to "'host-$ALICE'"),
        "ck_identities__host_user_id_length" to identity(CAROL, "host_user_id" to "''"),
        "ck_identities__key_version" to identity(CAROL, "key_version" to "0"),
        "ck_identities__kdf_salt_length" to identity(CAROL, "kdf_salt" to bytes(15)),
        "ck_identities__kdf_memory_kib" to identity(CAROL, "kdf_memory_kib" to "1048577"),
        "ck_identities__kdf_iterations" to identity(CAROL, "kdf_iterations" to "1"),
        "ck_identities__kdf_parallelism" to identity(CAROL, "kdf_parallelism" to "2"),
        "ck_identities__credentials_version" to identity(CAROL, "credentials_version" to "0"),
        "ck_identities__deleted" to identity(CAROL, "deleted_at" to NOW),
        "ck_identities__deleted" to identity(CAROL, "private_key_bundle" to "null"),
        "ck_identities__deleted" to identity(CAROL, *DELETED, "kdf_salt" to bytes(16)),
        "pk_identity_keys" to identityKey(ALICE, 1, signingByte = "a3"),
        "fk_identity_keys__user_id__identities" to identityKey(CAROL, 1, signingByte = "c2"),
        "uq_identity_keys__signing_public_key" to identityKey(ALICE, 2, signingByte = "a1"),
        "ck_identity_keys__crypto_suite" to identityKey(ALICE, 2, signingByte = "a5", "crypto_suite" to "2"),
        "ck_identity_keys__encryption_public_key_length" to identityKey(ALICE, 2, signingByte = "a6", "encryption_public_key" to bytes(31)),
        "ck_identity_keys__signing_public_key_length" to identityKey(ALICE, 2, signingByte = "a7", "signing_public_key" to bytes(33)),
        "ck_identity_keys__recovery_signing_public_key_length" to identityKey(ALICE, 2, signingByte = "a8", "recovery_signing_public_key" to bytes(31)),
        "ck_identity_keys__signature_length" to identityKey(ALICE, 2, signingByte = "aa", "signature" to bytes(64)),
        "ck_identity_keys__chain" to identityKey(ALICE, 2, signingByte = "ab", "recovery_signature" to "null"),
        "pk_vaults" to vault(VAULT),
        "fk_vaults__created_by_user_id__identities" to vault(OTHER_VAULT, "created_by_user_id" to "'$CAROL'"),
        "ck_vaults__kind" to vault(OTHER_VAULT, "kind" to "'other'"),
        "ck_vaults__key_version" to vault(OTHER_VAULT, "key_version" to "0"),
        "ck_vaults__log_seq" to vault(OTHER_VAULT, "log_seq" to "0"),
        "ck_vaults__log_head_hash_length" to vault(OTHER_VAULT, "log_head_hash" to bytes(31)),
        "ck_vaults__change_seq" to vault(OTHER_VAULT, "change_seq" to "-1"),
        "ck_vaults__live_section_count" to vault(OTHER_VAULT, "live_section_count" to "-1"),
        "ck_vaults__stored_entry_count" to vault(OTHER_VAULT, "live_section_count" to "2", "stored_entry_count" to "1"),
        "pk_vault_keys" to vaultKey(VAULT, 1),
        "fk_vault_keys__vault_id__vaults" to vaultKey(OTHER_VAULT, 1),
        "ck_vault_keys__key_commitment_length" to vaultKey(VAULT, 2, "key_commitment" to bytes(31)),
        "ck_vault_keys__version" to vaultKey(VAULT, 0, "previous_version" to "0", "previous_wrapped_key" to "null"),
        "ck_vault_keys__previous" to vaultKey(VAULT, 2, "previous_wrapped_key" to "null"),
        "ck_vault_keys__previous" to vaultKey(VAULT, 2, "previous_version" to "0"),
        "ck_vault_keys__previous" to vaultKey(VAULT, 2, "previous_version" to "2"),
        "ck_vault_keys__previous" to vaultKey(VAULT, 2, "previous_wrapped_key" to bytes(72)),
        "pk_vault_members" to member(VAULT, ALICE),
        "uq_vault_members__vault_id__owner" to member(VAULT, BOB),
        "fk_vault_members__vault_id__vaults" to member(OTHER_VAULT, BOB),
        "fk_vault_members__user_id_user_key_version__identity_keys" to member(VAULT, BOB, "role" to "'viewer'", "user_key_version" to "9"),
        "ck_vault_members__role" to member(VAULT, BOB, "role" to "'guest'"),
        "ck_vault_members__keys_digest_length" to member(VAULT, BOB, "keys_digest" to bytes(31)),
        "ck_vault_members__acceptance_complete" to member(VAULT, BOB, *NOT_ACCEPTED, "accepted_at" to NOW),
        "ck_vault_members__acceptance_complete" to member(VAULT, BOB, "acceptance_log_seq" to "null"),
        "ck_vault_members__acceptance_complete" to member(VAULT, BOB, "acceptance_signature" to bytes(64)),
        "pk_vault_envelopes" to envelope(VAULT, ALICE),
        "fk_vault_envelopes__vault_id_key_version__vault_keys" to envelope(VAULT, ALICE, "key_version" to "9"),
        "fk_vault_envelopes__vault_id_user_id__vault_members" to envelope(VAULT, BOB),
        "fk_vault_envelopes__user_id_user_key_version__identity_keys" to envelope(VAULT, ALICE, "user_key_version" to "9"),
        "ck_vault_envelopes__key_envelope_length" to envelope(VAULT, ALICE, "key_version" to "2", "key_envelope" to bytes(80)),
        "pk_vault_log" to log(VAULT, 1),
        "fk_vault_log__vault_id__vaults" to log(OTHER_VAULT, 1),
        "fk_vault_log__author_user_id_author_key_version__identity_keys" to log(VAULT, 2, *ROLE_SET, "author_key_version" to "9"),
        "ck_vault_log__key_version" to log(VAULT, 2, *ROLE_SET, "key_version" to "0"),
        "ck_vault_log__role" to log(VAULT, 2, *ROLE_SET, "role" to "'guest'"),
        "ck_vault_log__signature_length" to log(VAULT, 2, *ROLE_SET, "signature" to bytes(64)),
        "ck_vault_log__entry_hash_length" to log(VAULT, 2, *ROLE_SET, "entry_hash" to bytes(31)),
        "ck_vault_log__subject_keys_complete" to log(VAULT, 2, *ROLE_SET, "subject_key_version" to "null"),
        "ck_vault_log__key_commitment_length" to log(VAULT, 2, *ROTATED, "key_commitment" to bytes(31)),
        "ck_vault_log__checkpoint_length" to log(VAULT, 2, *ROTATED, "checkpoint" to bytes(31)),
        "ck_vault_log__checkpoint_size" to log(VAULT, 2, *ROTATED, "checkpoint_size" to "null"),
        "ck_vault_log__checkpoint_size" to log(VAULT, 2, *ROLE_SET, "checkpoint_size" to "1"),
        "ck_vault_log__checkpoint_size" to log(VAULT, 2, *ROTATED, "checkpoint_size" to "-1"),
        "ck_vault_log__vault_kind" to log(OTHER_VAULT_LOG, 1, "vault_kind" to "null"),
        "ck_vault_log__vault_kind" to log(OTHER_VAULT_LOG, 1, "vault_kind" to "'other'"),
        "ck_vault_log__vault_kind" to log(VAULT, 2, *ROLE_SET, "vault_kind" to "'shared'"),
        "ck_vault_log__confirmation" to log(VAULT, 2, *ROLE_SET, "confirmation" to bytes(65)),
        "ck_vault_log__confirmation" to log(VAULT, 2, "kind" to "'ownership_transferred'", "role" to "null"),
        "ck_vault_log__kind_shape" to log(VAULT, 2, *ROLE_SET, "role" to "null"),
        "ck_vault_log__kind_shape" to log(VAULT, 2, *ROLE_SET, "checkpoint" to bytes(32), "checkpoint_size" to "1"),
        "ck_vault_log__kind_shape" to log(VAULT, 2, *ROTATED, "checkpoint" to "null", "checkpoint_size" to "null"),
        "ck_vault_log__kind_shape" to log(VAULT, 2, "kind" to "'node_created'"),
        "ck_vault_log__kind_shape" to log(OTHER_VAULT_LOG, 1, "role" to "null"),
        "pk_checkpoint_leaves" to checkpointLeaf(VAULT, 1),
        "fk_checkpoint_leaves__vault_id_from_seq__vault_log" to checkpointLeaf(VAULT, 8, "section_name" to "'other'"),
        "fk_checkpoint_leaves__vault_id_until_seq__vault_log" to checkpointLeaf(VAULT, 1, "section_name" to "'other'", "until_seq" to "8"),
        "uq_checkpoint_leaves__vault_id_node_id_section_name__open" to checkpointLeaf(VAULT, 9),
        "ck_checkpoint_leaves__span" to checkpointLeaf(VAULT, 9, "section_name" to "'other'", "until_seq" to "1"),
        "ck_checkpoint_leaves__section_name_format" to checkpointLeaf(VAULT, 1, "section_name" to "'Other'"),
        "ck_checkpoint_leaves__data_version" to checkpointLeaf(VAULT, 1, "section_name" to "'other'", "data_version" to "0"),
        "ck_checkpoint_leaves__write_hash_length" to checkpointLeaf(VAULT, 1, "section_name" to "'other'", "write_hash" to bytes(31)),
        "pk_sections" to section(VAULT, "general", "change_seq" to "5"),
        "fk_sections__vault_id__vaults" to section(OTHER_VAULT, "billing"),
        "fk_sections__vault_id_vault_key_version__vault_keys" to section(VAULT, "billing", "vault_key_version" to "9", "change_seq" to "7"),
        "fk_sections__writer_user_id_writer_key_version__identity_keys" to section(VAULT, "billing", "writer_key_version" to "9", "change_seq" to "7"),
        "uq_sections__vault_id_change_seq" to section(VAULT, "billing", "change_seq" to "1"),
        "ck_sections__section_name_format" to section(VAULT, "Billing"),
        "ck_sections__data_version" to section(VAULT, "billing", "data_version" to "0"),
        "ck_sections__log_seq" to section(VAULT, "billing", "log_seq" to "0"),
        "ck_sections__log_head_hash_length" to section(VAULT, "billing", "log_head_hash" to bytes(31)),
        "ck_sections__previous_write_hash" to section(VAULT, "billing", "data_version" to "2", "change_seq" to "7"),
        "ck_sections__ciphertext_size" to section(VAULT, "billing", "ciphertext" to bytes(300)),
        "ck_sections__ciphertext_hash_length" to section(VAULT, "billing", "ciphertext_hash" to bytes(31)),
        "ck_sections__content" to section(VAULT, "billing", "deleted" to "true"),
        "ck_sections__content" to section(VAULT, "billing", "ciphertext_hash" to "null"),
        "ck_sections__content" to section(VAULT, "billing", "ciphertext" to "null"),
        "ck_sections__content" to section(VAULT, "billing", *SECTION_DELETED, "ciphertext_hash" to bytes(32)),
        "ck_sections__signature_length" to section(VAULT, "billing", "signature" to bytes(64)),
        "ck_sections__write_hash_length" to section(VAULT, "billing", "write_hash" to bytes(31)),
        "ck_sections__change_seq" to section(VAULT, "billing", "change_seq" to "0"),
        "pk_node_ends" to nodeEnd(VAULT, 7),
        "fk_node_ends__vault_id__vaults" to nodeEnd(OTHER_VAULT, 1),
        "fk_node_ends__writer_user_id_writer_key_version__identity_keys" to
            nodeEnd(VAULT, 7, "node_id" to "'$OTHER_NODE'", "writer_key_version" to "9"),
        "uq_node_ends__vault_id_change_seq" to nodeEnd(VAULT, 5, "node_id" to "'$OTHER_NODE'"),
        "ck_node_ends__change_seq" to nodeEnd(VAULT, 0, "node_id" to "'$OTHER_NODE'"),
        "ck_node_ends__deletion" to nodeEnd(VAULT, 7, "node_id" to "'$OTHER_NODE'", "signature" to "null"),
        "ck_node_ends__deletion" to nodeEnd(VAULT, 7, "node_id" to "'$OTHER_NODE'", "sections_digest" to bytes(31)),
    ).map { (constraint, statement) ->
        DynamicTest.dynamicTest(constraint) {
            val error = assertFailsWith<SQLException> {
                inTransaction { connection -> connection.run(statement) }
            }
            assertTrue(error.message.orEmpty().contains(constraint), "Expected $constraint, got: ${error.message}")
        }
    }

    @Test
    fun `deleting a vault row deletes everything in it`() {
        inTransaction { connection ->
            connection.run("delete from cloak.vaults where id = '$VAULT'")
            for (table in listOf("vault_keys", "vault_members", "vault_log", "checkpoint_leaves", "sections", "vault_envelopes", "node_ends")) {
                val count = connection.createStatement().use { it.executeQuery("select count(*) from cloak.$table").apply { next() }.getInt(1) }
                assertEquals(0, count, table)
            }
        }
    }

    @Test
    fun `an envelope goes with the membership`() {
        inTransaction { connection ->
            connection.run("delete from cloak.vault_members where vault_id = '$VAULT' and user_id = '$ALICE'")
            val count = connection.createStatement().use {
                it.executeQuery("select count(*) from cloak.vault_envelopes").apply { next() }.getInt(1)
            }
            assertEquals(0, count)
        }
    }

    @Test
    fun `every foreign key a deletion follows has an index on its own columns`() {
        val unindexed = """
            select c.conname from pg_constraint c
            where c.contype = 'f' and c.connamespace = 'cloak'::regnamespace and not exists (
                select 1 from pg_index i where i.indrelid = c.conrelid and i.indpred is null
                    and (i.indkey::smallint[])[0:cardinality(c.conkey) - 1] @> c.conkey
            )
        """
        inTransaction { connection ->
            val names = connection.createStatement().use { statement ->
                statement.executeQuery(unindexed).let { rows -> buildList { while (rows.next()) add(rows.getString(1)) } }
            }
            assertEquals(emptyList(), names)
        }
    }

    /** Rows and helpers. */
    private companion object {
        /** Seeded user with key version 1, owner of [VAULT]. */
        const val ALICE = "0192f5a4-7c3e-7b1a-9d2e-5f6a7b8c9d0e"
        /** Seeded user with key version 1 and no membership. */
        const val BOB = "0192f5a4-7c3e-7b1a-9d2e-5f6a7b8c9d1f"
        /** User without an identity. */
        const val CAROL = "0192f5a4-7c3e-7b1a-9d2e-5f6a7b8c9d2a"
        /** Seeded vault. */
        const val VAULT = "0192f5a3-0000-7aaa-8bbb-0123456789ab"
        /** A second seeded vault without a log, for first entries. */
        const val OTHER_VAULT_LOG = "0192f5a3-2222-7aaa-8bbb-0123456789ab"

        /** A vault that does not exist. */
        const val OTHER_VAULT = "0192f5a3-1111-7aaa-8bbb-0123456789ab"
        /** Node of every section row. */
        const val NODE = "0192f5a5-1111-7aaa-8bbb-0123456789ab"
        /** A second node. */
        const val OTHER_NODE = "0192f5a5-2222-7aaa-8bbb-0123456789ab"
        /** Instant of every row. */
        const val NOW = "'2026-11-06T10:00:00Z'"

        /** Fields of a deleted identity: a tombstone (`PROTOCOL.md` §5.7). */
        val DELETED = arrayOf(
            "host_user_id" to "null", "kdf_salt" to "null", "kdf_memory_kib" to "null", "kdf_iterations" to "null",
            "kdf_parallelism" to "null", "private_key_bundle" to "null", "recovery_key_bundle" to "null", "deleted_at" to NOW,
        )

        /** Fields of a member who never accepted. */
        val NOT_ACCEPTED = arrayOf(
            "acceptance_log_seq" to "null", "acceptance_key_version" to "null", "acceptance_signature" to "null", "accepted_at" to "null",
        )

        /** Fields of an invited viewer. */
        val INVITED = arrayOf("role" to "'viewer'", "added_by_user_id" to "'$ALICE'", *NOT_ACCEPTED)

        /** Fields of an entry about nobody. */
        val NO_SUBJECT = arrayOf("subject_user_id" to "null", "role" to "null", "subject_keys" to "null", "subject_key_version" to "null")

        /** Fields of a deleted section. */
        val SECTION_DELETED = arrayOf("deleted" to "true", "ciphertext" to "null", "ciphertext_hash" to "null")

        /** Fields of a node the host removed. */
        val BY_HOST = arrayOf(
            "log_seq" to "null", "log_head_hash" to "null", "sections_digest" to "null", "writer_user_id" to "null",
            "writer_key_version" to "null", "signature" to "null",
        )

        /** Fields of a valid `member_role_set` entry. */
        val ROLE_SET = arrayOf("kind" to "'member_role_set'", "role" to "'admin'")

        /** Fields of a valid `member_added` entry. */
        val ADDED = arrayOf("kind" to "'member_added'", "role" to "'viewer'")

        /** Fields of a valid `key_rotated` entry. */
        val ROTATED = arrayOf(
            "kind" to "'key_rotated'", *NO_SUBJECT, "key_commitment" to bytes(32), "checkpoint" to bytes(32), "checkpoint_size" to "1",
        )

        /** `n` bytes of `0xaa`. */
        fun bytes(n: Int): String = "decode(repeat('aa', $n), 'hex')"

        fun identity(user: String, vararg changes: Pair<String, String>) = insert(
            "identities",
            mapOf(
                "user_id" to "'$user'", "host_user_id" to "'host-$user'", "key_version" to "1", "kdf_salt" to bytes(16),
                "kdf_memory_kib" to "65536",
                "kdf_iterations" to "3", "kdf_parallelism" to "1", "private_key_bundle" to bytes(138),
                "recovery_key_bundle" to bytes(138), "credentials_version" to "1", "created_at" to NOW, "updated_at" to NOW,
            ),
            changes,
        )

        fun identityKey(user: String, version: Int, signingByte: String, vararg changes: Pair<String, String>) = insert(
            "identity_keys",
            mapOf(
                "user_id" to "'$user'", "key_version" to "$version", "crypto_suite" to "1", "encryption_public_key" to bytes(32),
                "signing_public_key" to "decode(repeat('$signingByte', 32), 'hex')", "recovery_signing_public_key" to bytes(32),
                "previous_keys_digest" to if (version == 1) "null" else bytes(32),
                "signature" to bytes(65), "recovery_signature" to if (version == 1) "null" else bytes(65),
                "created_at" to NOW,
            ),
            changes,
        )

        fun vault(id: String, vararg changes: Pair<String, String>) = insert(
            "vaults",
            mapOf(
                "id" to "'$id'", "kind" to "'shared'", "key_version" to "1", "log_seq" to "1", "log_head_hash" to bytes(32), "change_seq" to "1",
                "live_section_count" to "0", "stored_entry_count" to "0", "created_by_user_id" to "'$ALICE'", "created_at" to NOW,
            ),
            changes,
        )

        fun envelope(vault: String, user: String, vararg changes: Pair<String, String>) = insert(
            "vault_envelopes",
            mapOf(
                "vault_id" to "'$vault'", "key_version" to "1", "user_id" to "'$user'", "user_key_version" to "1",
                "key_envelope" to bytes(81),
            ),
            changes,
        )

        fun nodeEnd(vault: String, changeSeq: Int, vararg changes: Pair<String, String>) = insert(
            "node_ends",
            mapOf(
                "vault_id" to "'$vault'", "node_id" to "'$NODE'", "change_seq" to "$changeSeq", "log_seq" to "1", "log_head_hash" to bytes(32),
                "sections_digest" to bytes(32), "writer_user_id" to "'$ALICE'", "writer_key_version" to "1", "signature" to bytes(65),
                "ended_at" to NOW,
            ),
            changes,
        )

        fun vaultKey(vault: String, version: Int, vararg changes: Pair<String, String>) = insert(
            "vault_keys",
            mapOf(
                "vault_id" to "'$vault'", "version" to "$version", "key_commitment" to bytes(32),
                "previous_version" to "${maxOf(version - 1, 0)}", "previous_wrapped_key" to if (version == 1) "null" else bytes(73), "created_at" to NOW,
            ),
            changes,
        )

        fun member(vault: String, user: String, vararg changes: Pair<String, String>) = insert(
            "vault_members",
            mapOf(
                "vault_id" to "'$vault'", "user_id" to "'$user'", "role" to "'owner'", "user_key_version" to "1",
                "keys_digest" to bytes(32), "acceptance_log_seq" to "1", "acceptance_key_version" to "1",
                "acceptance_signature" to bytes(65), "accepted_at" to NOW,
            ),
            changes,
        )

        fun log(vault: String, seq: Int, vararg changes: Pair<String, String>) = insert(
            "vault_log",
            mapOf(
                "vault_id" to "'$vault'", "seq" to "$seq", "kind" to "'vault_created'",
                "vault_kind" to if (seq == 1) "'shared'" else "null", "subject_user_id" to "'$ALICE'",
                "role" to "'owner'", "key_version" to "1", "subject_keys" to bytes(32), "subject_key_version" to "1",
                "key_commitment" to if (seq == 1) bytes(32) else "null", "checkpoint" to "null",
                "author_user_id" to "'$ALICE'", "author_key_version" to "1", "signature" to bytes(65), "entry_hash" to bytes(32),
                "created_at" to NOW,
            ),
            changes,
        )

        fun checkpointLeaf(vault: String, fromSeq: Int, vararg changes: Pair<String, String>) = insert(
            "checkpoint_leaves",
            mapOf(
                "vault_id" to "'$vault'", "node_id" to "'$NODE'", "section_name" to "'general'", "data_version" to "1",
                "write_hash" to bytes(32), "from_seq" to "$fromSeq", "until_seq" to "null",
            ),
            changes,
        )

        fun section(vault: String, name: String, vararg changes: Pair<String, String>) = insert(
            "sections",
            mapOf(
                "vault_id" to "'$vault'", "node_id" to "'$NODE'", "section_name" to "'$name'",
                "vault_key_version" to "1", "data_version" to "1", "deleted" to "false", "log_seq" to "1",
                "log_head_hash" to bytes(32), "previous_write_hash" to "null", "writer_user_id" to "'$ALICE'",
                "writer_key_version" to "1", "ciphertext" to bytes(297), "ciphertext_hash" to bytes(32), "signature" to bytes(65), "write_hash" to bytes(32),
                "change_seq" to "1", "written_at" to NOW,
            ),
            changes,
        )

        /** An insert of [base] with [changes] applied. */
        fun insert(table: String, base: Map<String, String>, changes: Array<out Pair<String, String>>): String {
            val row = base + changes
            return "insert into cloak.$table (${row.keys.joinToString()}) values (${row.values.joinToString()})"
        }

        /** Runs SQL on a connection. */
        fun Connection.run(sql: String) {
            createStatement().use { it.execute(sql) }
        }

        /** Runs [block] in a transaction, rolled back unless [commit]. */
        fun inTransaction(commit: Boolean = false, block: (Connection) -> Unit) {
            TestPostgres.dataSource.connection.use { connection ->
                connection.autoCommit = false
                try {
                    block(connection)
                } finally {
                    if (commit) connection.commit() else connection.rollback()
                }
            }
        }
    }
}
