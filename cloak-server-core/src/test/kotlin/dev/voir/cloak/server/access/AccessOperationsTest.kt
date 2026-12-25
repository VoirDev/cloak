package dev.voir.cloak.server.access

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.vault.domain.Role
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.uuid.toJavaUuid

/** What the host learns about who reads what. */
class AccessOperationsTest {
    private val cloak = CloakFixture()
    private val access = cloak.server.access
    private val alice = cloak.user()
    private val bob = cloak.user()
    private val vault = cloak.vault(alice)

    /** A node of Alice's in [vault]. */
    private val node = NodeAddress(vault, cloak.act(alice, vault) { createNode() })

    /** A user's role in [vault]. */
    private fun role(user: TestClient): Role? = access.role(user.hostUserId.value, vault.value.toJavaUuid())

    /** Asserts that [node] and [vault] are nothing to a user. */
    private fun assertReadsNothing(user: TestClient) {
        assertNull(role(user))
        assertNull(access.canRead(user.hostUserId.value, node))
        assertTrue(access.readableNodes(user.hostUserId.value).isEmpty())
    }

    @Test
    fun `lists nodes by vault and id with the role there, page by page`() {
        val team = cloak.vault(alice)
        cloak.join(alice, vault, bob, Role.VIEWER)
        cloak.join(alice, team, bob)
        cloak.act(alice, cloak.vault(alice)) { createNode() }
        val more = cloak.act(alice, team) { List(4) { createNode().also { write(it, "login") } } }
        // The same id names another node in another vault.
        cloak.act(alice, team) { createNode(node.nodeId) }

        val pages = generateSequence(access.readableNodes(bob.hostUserId.value, limit = 2)) { page ->
            page.lastOrNull()?.let { access.readableNodes(bob.hostUserId.value, it.address, 2) }
        }.takeWhile { it.isNotEmpty() }.toList()

        val expected = (more + node.nodeId).map { ReadableNode(NodeAddress(team, it), Role.EDITOR) } + ReadableNode(node, Role.VIEWER)
        assertEquals(expected.sortedWith(compareBy({ it.address.vaultId.value }, { it.address.nodeId.value })), pages.flatten())
        for (limit in listOf(0, 1_001)) assertFailsWith<IllegalArgumentException> { access.readableNodes(bob.hostUserId.value, null, limit) }
    }

    @Test
    fun `counts only vaults the user accepted that are not deleted`() {
        cloak.invite(alice, vault, bob, Role.VIEWER)
        assertReadsNothing(bob)

        cloak.act(bob, vault) { accept() }
        assertEquals(Role.VIEWER to Role.VIEWER, role(bob) to access.canRead(bob.hostUserId.value, node))

        cloak.act(alice, vault) { delete() }
        assertReadsNothing(bob)
        assertReadsNothing(alice)
    }

    @Test
    fun `a node that ended or was never there is read by nobody`() {
        assertNull(access.canRead(alice.hostUserId.value, node.copy(vaultId = cloak.vault(alice))))
        assertNull(access.canRead(alice.hostUserId.value, node.copy(nodeId = NodeId(vault.value))))

        cloak.act(alice, vault) { deleteNode(node.nodeId) }

        assertNull(access.canRead(alice.hostUserId.value, node))
        assertEquals(emptyList(), access.readableNodes(alice.hostUserId.value))
        assertEquals(Role.OWNER, role(alice))
    }

    @Test
    fun `replacing keys takes nothing away from what the user reads`() {
        cloak.join(alice, vault, bob)
        cloak.replaceKeys(bob)

        assertEquals(Role.EDITOR to Role.EDITOR, role(bob) to access.canRead(bob.hostUserId.value, node))
    }

    @Test
    fun `a removed member, a deleted user and one who never registered read nothing`() {
        cloak.join(alice, vault, bob)
        cloak.act(alice, vault) { remove(bob.keys) }
        assertReadsNothing(bob)

        val vera = cloak.user().also { cloak.join(alice, vault, it) }
        cloak.server.identity.erase(vera.hostUserId)
        assertReadsNothing(vera)
        assertReadsNothing(TestClient())
        assertFailsWith<IllegalArgumentException> { access.role("", vault.value.toJavaUuid()) }
    }
}
