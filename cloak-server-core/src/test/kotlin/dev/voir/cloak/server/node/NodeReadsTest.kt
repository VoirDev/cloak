package dev.voir.cloak.server.node

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.testing.TestBlobs
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.uuid.Uuid

/** Reading one node, page by page. */
class NodeReadsTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val vault = cloak.vault(alice)

    /** A node with one section, `general`. */
    private val node = cloak.act(alice, vault) { createNode() }
    private val address = NodeAddress(vault, node)

    /** Every page of the node. */
    private fun pages() = generateSequence(cloak.server.nodes.get(alice.id, address)) { page ->
        page.nextCursor?.let { cloak.server.nodes.get(alice.id, address, it) }
    }.toList()

    @Test
    fun `an ended node tells how it ended and nothing else, an unused id is not found`() {
        cloak.act(alice, vault) { deleteNode(node) }

        val read = cloak.server.nodes.get(alice.id, address)

        assertTrue(read.sections.isEmpty())
        assertEquals(alice.id, read.end?.deletion?.writerUserId)
        assertNull(read.nextCursor)
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.nodes.get(alice.id, NodeAddress(vault, NodeId(Uuid.random()))) }
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.nodes.get(alice.id, NodeAddress(cloak.vault(alice), node)) }
    }

    @Test
    fun `pages follow the names within the budget, each section once, deletions included`() {
        cloak.act(alice, vault) {
            for (index in 1..9) write(node, "large_$index", TestBlobs.ciphertext(LARGEST_BLOCKS))
            erase(node, "gone")
        }

        val pages = pages()

        assertEquals(2, pages.size)
        for (page in pages) assertTrue(page.sections.sumOf { it.ciphertext?.size ?: 0 } <= Limits.MAX_PAGE_BYTES)
        val names = pages.flatMap { it.sections }.map { it.header.section.sectionName.value }
        assertEquals(listOf("general", "gone") + List(9) { "large_${it + 1}" }, names)
    }

    @Test
    fun `a page holds at most a hundred sections, and its cursor belongs to its node`() {
        cloak.storeSections(vault, alice, List(PageRequest.MAX_LIMIT + 20) { node to "s$it" })
        val other = cloak.act(alice, vault) { createNode() }

        val pages = pages()

        assertEquals(listOf(100, 21), pages.map { it.sections.size })
        val cursor = pages.first().nextCursor
        for ((of, with) in listOf(NodeAddress(vault, other) to cursor, address to "not-a-cursor")) {
            assertCloakError(CloakErrorCode.VALIDATION_FAILED) { cloak.server.nodes.get(alice.id, of, with) }
        }
    }

    @Test
    fun `a node that ends between two pages says so`() {
        cloak.storeSections(vault, alice, List(PageRequest.MAX_LIMIT) { node to "s$it" })
        val first = cloak.server.nodes.get(alice.id, address)
        cloak.act(alice, vault) { deleteNode(node) }

        val next = cloak.server.nodes.get(alice.id, address, first.nextCursor)

        assertEquals(node to 0, next.end?.nodeId to next.sections.size)
    }

    /** Constants. */
    private companion object {
        /** Padding blocks of the largest section, just under 1 MiB. */
        const val LARGEST_BLOCKS = 4_095
    }
}
