package dev.voir.cloak.server

import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.UpdateCredentialsCommand
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.protocol.Merkle
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.testing.TestAction
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.testing.TestPostgres
import dev.voir.cloak.server.testing.TestProtocol
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.Vault
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import javax.sql.DataSource
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Instant
import kotlin.uuid.Uuid
import kotlin.uuid.toJavaUuid
import kotlinx.io.bytestring.ByteString

/** A Cloak server on a fresh `cloak` schema, with a controllable clock and helpers that act like a client. */
internal class CloakFixture(settings: CloakSettings = CloakSettings.defaults()) {
    /** Controllable time. */
    val clock = TestClock(Instant.parse("2026-11-06T10:00:00Z"))

    /** The fresh database. */
    val dataSource: DataSource = TestPostgres.freshDataSource()

    /** Server under test. */
    val server = CloakServer(dataSource, clock, settings)

    /** Runs one SQL statement on the database directly, as an operator would, to set up a state. */
    fun sql(statement: String) {
        dataSource.connection.use { connection -> connection.createStatement().use { it.execute(statement) } }
    }

    /** Reads one number from the database directly, such as a row count. */
    fun number(query: String): Long =
        dataSource.connection.use { connection ->
            connection.createStatement().use { it.executeQuery(query).apply { next() }.getLong(1) }
        }

    /** Reads one text from the database directly. */
    fun text(query: String): String? =
        dataSource.connection.use { connection ->
            connection.createStatement().use { it.executeQuery(query).apply { next() }.getString(1) }
        }

    /** Waits until [count] requests wait for a lock another connection holds. */
    fun awaitBlocked(count: Long) {
        val end = System.nanoTime() + 10_000_000_000
        while (number("select count(*) from pg_stat_activity where wait_event_type = 'Lock'") < count) {
            check(System.nanoTime() < end) { "No request waits for a lock" }
            Thread.sleep(10)
        }
    }

    /** Registers a new user with a fresh identity. */
    fun user(): TestClient = TestClient().also { server.identity.register(it.hostUserId, it.registration()) }

    /** Puts a request of [user] to a vault together and applies it; returns what [build] does. */
    fun <T> act(user: TestClient, vault: VaultId, build: TestAction.() -> T): T {
        val action = TestAction(server, user, vault)
        return action.build().also { action.apply() }
    }

    /** Creates a vault. */
    fun vault(owner: TestClient, kind: VaultKind = VaultKind.SHARED): VaultId =
        VaultId(Uuid.random()).also { act(owner, it) { create(kind) } }

    /** Invites a person. */
    fun invite(admin: TestClient, vault: VaultId, user: TestClient, role: Role = Role.EDITOR) {
        act(admin, vault) { add(user.keys, role) }
    }

    /** Adds a member, who accepts the vault. */
    fun join(admin: TestClient, vault: VaultId, user: TestClient, role: Role = Role.EDITOR) {
        invite(admin, vault, user, role)
        act(user, vault) { accept() }
    }

    /** Replaces the keys of [user]; their device signs with the new ones from here on. */
    fun replaceKeys(user: TestClient) {
        server.identity.replaceKeys(user.id, user.replaceKeys(soon())) {}
    }

    /** The vault as [user] sees it. */
    fun view(user: TestClient, vault: VaultId): Vault = TestAction.view(server, user, vault)

    /** A `notAfter` that has not passed: a minute ahead. */
    fun soon(): Long = clock.now.epochSeconds + 60

    /**
     * Stores sections of 256 bytes each straight in the database, as writes the server took: what a
     * vault does with its content is tested without signing every write. The change numbers go on
     * from the vault's.
     *
     * @return The leaves a checkpoint over them holds.
     */
    fun storeSections(vault: VaultId, writer: TestClient, sections: List<Pair<NodeId, String>>, logSeq: Long = 1): List<CheckpointLeaf> {
        val leaves = sections.map { (node, name) -> CheckpointLeaf(node, SectionName(name), 1, TestBlobs.random(32)) }
        dataSource.connection.use { connection ->
            connection.autoCommit = false
            connection.prepareStatement(
                """
                insert into cloak.sections (vault_id, node_id, section_name, vault_key_version, data_version, deleted, log_seq,
                    log_head_hash, writer_user_id, writer_key_version, ciphertext, ciphertext_hash, signature, write_hash,
                    change_seq, written_at)
                select v.id, ?, ?, 1, 1, false, $logSeq, sha256('head'), w.user_id, w.key_version,
                    decode('01' || repeat('aa', 296), 'hex'), sha256('text'), decode('01' || repeat('aa', 64), 'hex'), ?,
                    v.change_seq + ?, now()
                from cloak.vaults v, cloak.identities w where v.id = '${vault.value}' and w.user_id = '${writer.id.value}'
                """.trimIndent(),
            ).use { insert ->
                leaves.forEachIndexed { index, leaf ->
                    insert.setObject(1, leaf.nodeId.value.toJavaUuid())
                    insert.setString(2, leaf.sectionName.value)
                    insert.setBytes(3, leaf.writeHash.toByteArray())
                    insert.setLong(4, index + 1L)
                    insert.addBatch()
                    if (index % 1_000 == 999) insert.executeBatch()
                }
                insert.executeBatch()
            }
            connection.createStatement().use {
                it.execute(
                    "update cloak.vaults set change_seq = change_seq + ${leaves.size}, live_section_count = live_section_count + ${leaves.size}, " +
                        "stored_entry_count = stored_entry_count + ${leaves.size} where id = '${vault.value}'",
                )
            }
            connection.commit()
        }
        return leaves.sortedWith(Merkle.sectionOrder)
    }

    /** Signs a credentials change of [user] from version [expected]. */
    fun credentialsChange(
        user: TestClient,
        expected: Int,
        kdf: KdfParams = KdfParams(TestBlobs.random(16), 131_072, 4),
        bundle: ByteString = TestBlobs.blob(BlobRules.FIRST_BUNDLE_BYTES),
    ): UpdateCredentialsCommand = TestProtocol.credentialsChange(user, expected, kdf, bundle)

    /** A clock the test moves. */
    class TestClock(var now: Instant) : Clock {
        override fun now(): Instant = now

        /** Moves time forward. */
        fun advance(by: Duration) {
            now += by
        }
    }
}
