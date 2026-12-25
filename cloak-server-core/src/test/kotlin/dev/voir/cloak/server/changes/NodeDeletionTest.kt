package dev.voir.cloak.server.changes

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.assertInvalid
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.race
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.section.domain.SeenSection
import dev.voir.cloak.server.testing.TestAction
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.vault.domain.Role
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.uuid.Uuid

/** A node deleted by a member's signature over exactly the sections it held. */
class NodeDeletionTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()
    private val vault = cloak.vault(alice).also { cloak.join(alice, it, bob) }

    /** A node in [vault] with two live sections and a deleted one. */
    private val node = NodeId(Uuid.random()).also { id ->
        cloak.act(alice, vault) {
            createNode(id)
            write(id, "login")
            write(id, "old")
            erase(id, "old")
        }
    }

    @Test
    fun `it ends with everything it stored, for good, and says who ended it`() {
        val before = cloak.server.sections.headers(alice.id, vault).lastChangeSeq

        val changed = cloak.act(bob, vault) { deleteNode(node) }.let { cloak.server.sections.list(alice.id, vault, before) }

        assertTrue(changed.items.isEmpty())
        val end = changed.ended.single()
        assertEquals(node to bob.id, end.nodeId to end.deletion?.writerUserId)
        assertEquals(before + 1 to cloak.clock.now, end.changeSeq to end.endedAt)
        assertEquals(0 to 1L, cloak.number("select count(*) from cloak.sections").toInt() to cloak.number("select stored_entry_count from cloak.vaults"))
        assertCloakError(CloakErrorCode.NODE_ENDED) { cloak.act(alice, vault) { write(node) } }
        assertCloakError(CloakErrorCode.NODE_ENDED) { cloak.act(alice, vault) { createNode(node) } }
        assertCloakError(CloakErrorCode.NODE_ENDED) { cloak.act(alice, vault) { deleteNode(node, listOf(seen())) } }
    }

    /** The node's first live section, as Alice saw it. */
    private fun TestAction.seen() = live(node).firstOrNull() ?: SeenSection(
        SectionName("general"),
        1,
        TestBlobs.random(32),
    )

    @Test
    fun `it is refused unless it names exactly what the node holds now`() {
        val stale = TestAction(cloak.server, alice, vault).apply { deleteNode(node) }
        cloak.act(bob, vault) { write(node, "login") }

        assertCloakError(CloakErrorCode.VAULT_CHANGED) { stale.apply() }
        assertCloakError(CloakErrorCode.VAULT_CHANGED) { cloak.act(alice, vault) { deleteNode(node, live(node).take(1)) } }
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.act(alice, vault) { deleteNode(NodeId(Uuid.random()), live(node)) } }
        assertInvalid("order", "/changes/0/sections") { cloak.act(alice, vault) { deleteNode(node, live(node).reversed()) } }
        assertCloakError(CloakErrorCode.VALIDATION_FAILED) { cloak.act(alice, vault) { deleteNode(node, emptyList()) } }
    }

    @Test
    fun `it cites the head and is signed by an editor`() {
        val viewer = cloak.user().also { cloak.join(alice, vault, it, Role.VIEWER) }
        assertCloakError(CloakErrorCode.ROLE_REQUIRED) { cloak.act(viewer, vault) { deleteNode(node) } }
        fun forged(change: (CloakChange.DeleteNode) -> CloakChange.DeleteNode) = cloak.act(bob, vault) {
            deleteNode(node)
            changes[0] = change(changes.single() as CloakChange.DeleteNode)
        }

        assertCloakError(CloakErrorCode.BAD_SIGNATURE) { forged { it.copy(signature = TestBlobs.blob(65)) } }
        assertCloakError(CloakErrorCode.VAULT_CHANGED) { forged { it.copy(logSeq = 1) } }
        assertEquals(2, cloak.server.nodes.get(alice.id, NodeAddress(vault, node)).sections.count { !it.header.deleted })
    }

    @Test
    fun `a write before it in the request goes with the node`() {
        cloak.act(alice, vault) {
            val leaf = write(node, "login")
            val seen = live(node).map { if (it.sectionName == leaf.sectionName) it.copy(dataVersion = leaf.dataVersion, writeHash = leaf.writeHash) else it }
            deleteNode(node, seen)
        }

        assertEquals(0, cloak.number("select count(*) from cloak.sections"))
        assertEquals(1, cloak.number("select stored_entry_count from cloak.vaults"))
    }

    @Test
    fun `a write and a deletion at once give one of the two`() {
        val deletion = TestAction(cloak.server, alice, vault).apply { deleteNode(node) }
        val write = TestAction(cloak.server, bob, vault).apply { write(node) }

        val outcomes = race(listOf({ deletion.apply() }, { write.apply() }))

        assertTrue(outcomes in listOf(listOf(null, CloakErrorCode.NODE_ENDED), listOf(CloakErrorCode.VAULT_CHANGED, null)), "$outcomes")
    }
}
