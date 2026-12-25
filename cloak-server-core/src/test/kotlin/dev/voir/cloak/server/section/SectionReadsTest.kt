package dev.voir.cloak.server.section

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.assertInvalid
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.uuid.Uuid

/** Reading sections: a vault's change feed, and headers. */
class SectionReadsTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()
    private val vault = cloak.vault(alice)

    /** A node of Alice's in [vault], with one section, `general`. */
    private val node = cloak.act(alice, vault) { createNode() }

    /** A section of a node in [vault]. */
    private fun ref(name: String, id: NodeId = node) = SectionRef(vault, id, SectionName(name))

    @Test
    fun `members who accepted read, invited ones are told to accept, and nobody else sees a vault`() {
        val reads = listOf<(VaultId) -> Unit>(
            { cloak.server.sections.list(bob.id, it) },
            { cloak.server.sections.headers(bob.id, it) },
            { cloak.server.sections.headers(bob.id, it, listOf(SectionRef(it, node, SectionName("general")))) },
            { cloak.server.nodes.get(bob.id, NodeAddress(it, node)) },
        )
        for (hidden in listOf(vault, VaultId(Uuid.random()))) for (read in reads) assertCloakError(CloakErrorCode.NOT_FOUND) { read(hidden) }

        cloak.invite(alice, vault, bob, Role.VIEWER)
        for (read in reads) assertCloakError(CloakErrorCode.NOT_ACCEPTED) { read(vault) }
        cloak.act(bob, vault) { accept() }
        for (read in reads) read(vault)

        cloak.act(alice, vault) { delete() }
        for (read in reads) assertCloakError(CloakErrorCode.NOT_FOUND) { read(vault) }
    }

    @Test
    fun `the feed lists what changed since a number, deletions and ends included`() {
        val gone = cloak.act(alice, vault) {
            write(node, "login")
            createNode()
        }
        val start = cloak.server.sections.list(alice.id, vault)
        assertEquals(3 to start.lastChangeSeq, start.items.size to start.throughChangeSeq)

        cloak.act(alice, vault) {
            erase(node, "login")
            deleteNode(gone)
        }
        val next = cloak.server.sections.list(alice.id, vault, afterChange = start.throughChangeSeq)

        val item = next.items.single()
        assertTrue(item.header.deleted)
        assertNull(item.ciphertext)
        assertEquals(gone to alice.id, next.ended.single().let { it.nodeId to it.deletion?.writerUserId })
        assertTrue(cloak.server.sections.list(alice.id, vault, afterChange = next.throughChangeSeq).items.isEmpty())
        assertInvalid("minimum", "#/query/afterChange") { cloak.server.sections.list(alice.id, vault, afterChange = -1) }
        assertCloakError(CloakErrorCode.VALIDATION_FAILED) { cloak.server.sections.list(alice.id, vault, limit = PageRequest.MAX_LIMIT + 1) }
    }

    @Test
    fun `small pages cover writes and ends once, without a gap`() {
        repeat(6) { index ->
            val gone = cloak.act(alice, vault) {
                write(node, "s$index")
                createNode()
            }
            if (index % 2 == 0) cloak.act(alice, vault) { deleteNode(gone) }
        }

        for (limit in 1..4) {
            val pages = generateSequence(cloak.server.sections.list(alice.id, vault, limit = limit)) { page ->
                page.takeIf { it.throughChangeSeq < it.lastChangeSeq }
                    ?.let { cloak.server.sections.list(alice.id, vault, it.throughChangeSeq, limit) }
            }.toList()
            val headers = generateSequence(cloak.server.sections.headers(alice.id, vault, limit = limit)) { page ->
                page.takeIf { it.throughChangeSeq < it.lastChangeSeq }
                    ?.let { cloak.server.sections.headers(alice.id, vault, it.throughChangeSeq, limit) }
            }.toList()

            val read = pages.flatMap { it.items }.map { it.header }
            assertEquals(10 to 10, read.size to read.map { it.section }.toSet().size)
            assertEquals(read, headers.flatMap { it.items })
            assertEquals(3, pages.flatMap { it.ended }.map { it.nodeId }.toSet().size)
            assertEquals(pages.flatMap { it.ended }, headers.flatMap { it.ended })
            for (page in pages) assertTrue((page.items.map { it.header.changeSeq } + page.ended.map { it.changeSeq }).all { it <= page.throughChangeSeq })
        }
    }

    @Test
    fun `a page of the feed ends at the budget of ciphertext`() {
        val names = List(18) { "large_%02d".format(it) }
        cloak.act(alice, vault) { names.forEach { write(node, it, TestBlobs.ciphertext(LARGEST_BLOCKS)) } }

        val pages = generateSequence(cloak.server.sections.list(alice.id, vault, 1, PageRequest.MAX_LIMIT)) { page ->
            page.takeIf { it.throughChangeSeq < it.lastChangeSeq }
                ?.let { cloak.server.sections.list(alice.id, vault, it.throughChangeSeq, PageRequest.MAX_LIMIT) }
        }.toList()

        assertEquals(3, pages.size)
        for (page in pages) assertTrue(page.items.sumOf { it.ciphertext?.size ?: 0 } <= Limits.MAX_PAGE_BYTES)
        assertEquals(names, pages.flatMap { it.items }.map { it.header.section.sectionName.value })
    }

    @Test
    fun `headers of named sections come with the missing ones and the ends of their nodes`() {
        val gone = cloak.act(alice, vault) {
            write(node, "login")
            erase(node, "login")
            createNode()
        }
        cloak.act(alice, vault) { deleteNode(gone) }
        val asked = listOf(ref("login"), ref("general", gone), ref("never"), ref("general"))

        val batch = cloak.server.sections.headers(alice.id, vault, asked)

        assertEquals(listOf(ref("login"), ref("general")), batch.items.map { it.section })
        assertEquals(listOf(ref("general", gone), ref("never")), batch.missing)
        assertEquals(listOf(gone), batch.ended.map { it.nodeId })
        for (wrong in listOf(emptyList(), List(2) { ref("a") }, List(Limits.MAX_BATCH_SIZE + 1) { ref("s$it") })) {
            assertCloakError(CloakErrorCode.VALIDATION_FAILED) { cloak.server.sections.headers(alice.id, vault, wrong) }
        }
        assertFailsWith<IllegalArgumentException> {
            cloak.server.sections.headers(alice.id, vault, listOf(ref("a").copy(vaultId = VaultId(Uuid.random()))))
        }
    }

    /** Constants. */
    private companion object {
        /** Padding blocks of the largest section, just under 1 MiB. */
        const val LARGEST_BLOCKS = 4_095
    }
}
