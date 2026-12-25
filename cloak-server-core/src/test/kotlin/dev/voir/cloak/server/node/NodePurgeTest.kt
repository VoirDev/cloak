package dev.voir.cloak.server.node

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.node.domain.PurgeResult
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.uuid.Uuid

/** Nodes removed on the host's word. */
class NodePurgeTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()
    private val vault = cloak.vault(alice)

    /** A node of Alice's in [vault]. */
    private val node = cloak.act(alice, vault) { createNode() }

    /** Purges one node for a user. */
    private fun purge(user: TestClient, id: NodeId = node, of: VaultId = vault): PurgeResult =
        NodeAddress(of, id).let { cloak.server.nodes.purge(user.hostUserId.value, listOf(it)).getValue(it) }

    /** How many sections are stored. */
    private fun stored(): Long = cloak.number("select count(*) from cloak.sections")

    @Test
    fun `it ends for good, unsigned, and a second time changes nothing`() {
        val before = cloak.server.sections.list(alice.id, vault).throughChangeSeq

        assertEquals(PurgeResult.PURGED, purge(alice))

        val end = cloak.server.sections.list(alice.id, vault, before).ended.single()
        assertEquals(node to before + 1, end.nodeId to end.changeSeq)
        assertNull(end.deletion)
        assertEquals(0L to 1L, stored() to cloak.number("select stored_entry_count from cloak.vaults"))
        assertCloakError(CloakErrorCode.NODE_ENDED) { cloak.act(alice, vault) { write(node) } }
        assertEquals(PurgeResult.ALREADY_GONE, purge(alice))
        assertEquals(before + 1, cloak.server.sections.list(alice.id, vault).lastChangeSeq)
    }

    @Test
    fun `one call ends nodes of several vaults and tells what came of each`() {
        val other = cloak.vault(alice)
        val (first, second) = cloak.act(alice, other) { createNode() to createNode() }
        val deleted = cloak.act(alice, vault) { createNode() }.also { id -> cloak.act(alice, vault) { deleteNode(id) } }
        val foreign = cloak.vault(bob).also { cloak.join(bob, it, alice, Role.EDITOR) }
        val theirs = cloak.act(bob, foreign) { createNode() }
        val expected = mapOf(
            NodeAddress(vault, node) to PurgeResult.PURGED,
            NodeAddress(other, first) to PurgeResult.PURGED,
            NodeAddress(other, second) to PurgeResult.PURGED,
            NodeAddress(vault, deleted) to PurgeResult.ALREADY_GONE,
            // The id of a node of another vault names nothing here.
            NodeAddress(vault, first) to PurgeResult.NOT_FOUND,
            NodeAddress(foreign, theirs) to PurgeResult.NOT_ADMIN,
            NodeAddress(VaultId(Uuid.random()), node) to PurgeResult.NOT_FOUND,
        )

        assertEquals(expected, cloak.server.nodes.purge(alice.hostUserId.value, expected.keys))
        assertEquals(1, stored())
        assertEquals(emptyMap(), cloak.server.nodes.purge(alice.hostUserId.value, emptyList()))
    }

    @Test
    fun `only an admin or the owner who accepted the vault removes`() {
        cloak.invite(alice, vault, bob, Role.ADMIN)
        assertEquals(PurgeResult.NOT_FOUND, purge(bob))
        val editor = cloak.user().also { cloak.join(alice, vault, it) }

        assertEquals(PurgeResult.NOT_ADMIN, purge(editor))
        assertEquals(listOf(PurgeResult.NOT_FOUND, PurgeResult.NOT_FOUND), listOf(purge(cloak.user()), purge(TestClient())))
        cloak.act(bob, vault) { accept() }
        assertEquals(PurgeResult.PURGED, purge(bob))
    }

    @Test
    fun `nothing is removed for a deleted user or in a deleted vault`() {
        cloak.join(alice, vault, bob, Role.ADMIN)
        cloak.server.identity.erase(bob.hostUserId)
        assertEquals(PurgeResult.NOT_ADMIN, purge(bob))
        assertEquals(1, stored())

        cloak.act(alice, vault) { delete() }
        assertEquals(PurgeResult.NOT_FOUND, purge(alice))
    }

    @Test
    fun `takes at most as many nodes as a request has changes`() {
        val many = List(Limits.MAX_CHANGES_PER_REQUEST + 1) { NodeAddress(vault, NodeId(Uuid.random())) }

        assertFailsWith<IllegalArgumentException> { cloak.server.nodes.purge(alice.hostUserId.value, many) }
        assertFailsWith<IllegalArgumentException> { cloak.server.nodes.purge("", listOf(NodeAddress(vault, node))) }
    }

    @Test
    fun `a role taken away while it waits for the vault is read again under the lock`() {
        cloak.join(alice, vault, bob, Role.ADMIN)

        assertEquals(
            PurgeResult.NOT_ADMIN,
            purgeAfter("update cloak.vault_members set role = 'viewer' where vault_id = '${vault.value}' and user_id = '${bob.id.value}'"),
        )
        assertEquals(1, stored())
    }

    @Test
    fun `a vault erased while it waits leaves nothing to remove`() {
        cloak.join(alice, vault, bob, Role.ADMIN)

        assertEquals(PurgeResult.NOT_FOUND, purgeAfter("delete from cloak.vaults where id = '${vault.value}'"))
    }

    /** Purges [node] for Bob while another transaction holds its vault, makes a change and commits. */
    private fun purgeAfter(change: String): PurgeResult =
        cloak.dataSource.connection.use { holder ->
            holder.autoCommit = false
            holder.createStatement().use { statement ->
                statement.execute("select 1 from cloak.vaults where id = '${vault.value}' for update")
                statement.execute(change)
            }
            Executors.newSingleThreadExecutor().use { pool ->
                val purge = pool.submit<PurgeResult> { purge(bob) }
                cloak.awaitBlocked(1)
                holder.commit()
                purge.get(30, TimeUnit.SECONDS)
            }
        }
}
