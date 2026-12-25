package dev.voir.cloak.server.changes

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.assertInvalid
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.race
import dev.voir.cloak.server.section.domain.SectionWriteInput
import dev.voir.cloak.server.testing.TestAction
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.vault.domain.Role
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.uuid.Uuid
import kotlinx.io.bytestring.ByteString

/** Section writes: what each has to match, and what it counts against. */
class SectionWritesTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()
    private val vault = cloak.vault(alice).also { cloak.join(alice, it, bob) }

    /** A node in [vault] with one section, `general`. */
    private val node = cloak.act(alice, vault) { createNode() }

    /** Asserts what the vault stores, by its rows and by its counters. */
    private fun assertCounts(live: Long, stored: Long) {
        val rows = "from cloak.sections where vault_id = '${vault.value}'"
        val ends = cloak.number("select count(*) from cloak.node_ends where vault_id = '${vault.value}'")
        assertEquals(live to stored, cloak.number("select count(*) $rows and not deleted") to cloak.number("select count(*) $rows") + ends)
        val row = "from cloak.vaults where id = '${vault.value}'"
        assertEquals(live to stored, cloak.number("select live_section_count $row") to cloak.number("select stored_entry_count $row"))
    }

    /** The node's live sections as Alice reads them, by name. */
    private fun sections() = cloak.server.nodes.get(alice.id, NodeAddress(vault, node)).sections
        .filter { !it.header.deleted }
        .associateBy { it.header.section.sectionName.value }

    @Test
    fun `a node is created with its sections, and any editor goes on writing them`() {
        val blob = TestBlobs.ciphertext()
        val id = NodeId(Uuid.random())
        cloak.act(bob, vault) {
            createNode(id)
            write(id, "login", blob)
        }
        cloak.act(alice, vault) { write(id, "login") }

        val stored = cloak.server.nodes.get(bob.id, NodeAddress(vault, id)).sections
        assertEquals(listOf(bob.id to 1L, alice.id to 2L), stored.map { it.header.writerUserId to it.header.dataVersion })
        assertEquals(cloak.clock.now, stored.first().header.writtenAt)
        assertCounts(live = 3, stored = 3)
    }

    @Test
    fun `each write chains to the one before, deletions included, also within a request`() {
        val last = cloak.act(bob, vault) {
            write(node, "login")
            erase(node, "login")
            write(node, "login")
        }
        assertEquals(3L to last.writeHash, sections().getValue("login").header.let { it.dataVersion to it.writeHash })

        cloak.act(alice, vault) { erase(node, "login") }
        assertEquals(setOf("general"), sections().keys)
        assertCounts(live = 1, stored = 2)
        cloak.act(alice, vault) { write(node, "login") }

        assertEquals(5, sections().getValue("login").header.dataVersion)
        assertCounts(live = 2, stored = 2)
    }

    @Test
    fun `a node is created once, and nothing is written to one nobody created`() {
        fun send(creates: Boolean, id: NodeId) = cloak.act(alice, vault) {
            write(id)
            changes[0] = (changes.single() as CloakChange.WriteSection).copy(createsNode = creates)
        }

        assertCloakError(CloakErrorCode.ALREADY_EXISTS) { send(creates = true, node) }
        assertCloakError(CloakErrorCode.NOT_FOUND) { send(creates = false, NodeId(Uuid.random())) }
        assertInvalid("creates_node", "/changes/1/createsNode") {
            cloak.act(alice, vault) {
                write(createNode(), "login")
                changes[1] = (changes[1] as CloakChange.WriteSection).copy(createsNode = false)
            }
        }
        // The same id in another vault names another node.
        cloak.act(alice, cloak.vault(alice)) { createNode(node) }
    }

    @Test
    fun `a node is never left without a section but by its deletion`() {
        assertInvalid("last_section", "/changes/0") { cloak.act(alice, vault) { erase(node) } }
        assertInvalid("last_section", "/changes/1") {
            cloak.act(alice, vault) {
                val id = createNode()
                erase(id)
            }
        }
        cloak.act(alice, vault) {
            erase(node)
            write(node, "login")
        }

        assertEquals(setOf("login"), sections().keys)
    }

    @Test
    fun `a write on something read before it changed is refused, whole request and all`() {
        fun refused(change: (SectionWriteInput) -> SectionWriteInput) = assertCloakError(CloakErrorCode.VAULT_CHANGED) {
            cloak.act(bob, vault) {
                write(node, "login")
                write(node, change = change)
            }
        }
        val head = TestAction(cloak.server, alice, vault).head()
        cloak.invite(alice, vault, cloak.user())

        val refusals = listOf(
            refused { it.copy(dataVersion = 1, previousWriteHash = null) },
            refused { it.copy(previousWriteHash = TestBlobs.random(32)) },
            refused { it.copy(dataVersion = 3) },
            refused { it.copy(logSeq = head.seq, logHeadHash = head.hash) },
            refused { it.copy(logHeadHash = TestBlobs.random(32)) },
            refused { it.copy(vaultKeyVersion = 2) },
        )

        assertEquals(setOf(1 to vault), refusals.map { it.change to it.vaultId }.toSet())
        assertCounts(live = 1, stored = 1)
    }

    @Test
    fun `only an editor who accepted the vault writes, with their current keys and a true signature`() {
        val viewer = cloak.user().also { cloak.join(alice, vault, it, Role.VIEWER) }
        val invited = cloak.user().also { cloak.invite(alice, vault, it) }
        val byAlice = TestAction(cloak.server, alice, vault).apply { write(node) }

        assertEquals(Role.EDITOR, assertCloakError(CloakErrorCode.ROLE_REQUIRED) { cloak.act(viewer, vault) { write(node) } }.role)
        assertCloakError(CloakErrorCode.NOT_ACCEPTED) { cloak.act(invited, vault) { createNode() } }
        assertCloakError(CloakErrorCode.BAD_SIGNATURE) { cloak.server.vaults.apply(bob.id, vault, byAlice.changes) }
        val old = bob.device()
        cloak.replaceKeys(bob)
        assertEquals(2, assertCloakError(CloakErrorCode.IDENTITY_VERSION_CONFLICT) { cloak.act(old, vault) { write(node) } }.currentVersion)
        assertCloakError(CloakErrorCode.NOT_ACCEPTED) { cloak.act(bob, vault) { write(node) } }
        cloak.act(bob, vault) {
            record()
            accept()
            write(node)
        }
    }

    @Test
    fun `the form of a write is checked first`() {
        fun refuse(rule: String, field: String, change: (SectionWriteInput) -> SectionWriteInput) =
            assertInvalid(rule, "/changes/0/$field") {
                cloak.act(alice, vault) {
                    write(node)
                    val signed = changes.single() as CloakChange.WriteSection
                    changes[0] = signed.copy(input = change(signed.input))
                }
            }

        refuse("minimum", "dataVersion") { it.copy(dataVersion = 0) }
        refuse("minimum", "logSeq") { it.copy(logSeq = 0) }
        refuse("minimum", "vaultKeyVersion") { it.copy(vaultKeyVersion = 0) }
        refuse("range", "writerKeyVersion") { it.copy(writerKeyVersion = 0) }
        refuse("size", "logHeadHash") { it.copy(logHeadHash = TestBlobs.random(31)) }
        refuse("size", "previousWriteHash") { it.copy(previousWriteHash = TestBlobs.random(31)) }
        refuse("absent", "previousWriteHash") { it.copy(previousWriteHash = ByteString(ByteArray(32))) }
        refuse("deletion", "ciphertext") { it.copy(deleted = true) }
        refuse("deletion", "ciphertext") { it.copy(ciphertext = null) }
        refuse("size", "ciphertext") { it.copy(ciphertext = TestBlobs.blob(300)) }
        refuse("size", "ciphertext") { it.copy(ciphertext = TestBlobs.ciphertext(4_096)) }
        refuse("size", "signature") { it.copy(signature = TestBlobs.blob(64)) }
    }

    @Test
    fun `a node holds at most a thousand live sections`() {
        cloak.storeSections(vault, alice, List(Limits.MAX_SECTIONS_PER_NODE - 1) { node to "s$it" })

        assertInvalid("max_node_sections", "/changes/0") { cloak.act(alice, vault) { write(node, "more") } }
        cloak.act(alice, vault) {
            erase(node, "s1")
            write(node, "more")
        }

        assertCounts(live = 1_000, stored = 1_001)
    }

    @Test
    fun `a full vault takes updates and deletions, but no new live section`() {
        cloak.sql("update cloak.vaults set live_section_count = ${Limits.MAX_SECTIONS_PER_VAULT}, stored_entry_count = ${Limits.MAX_SECTIONS_PER_VAULT} where id = '${vault.value}'")

        assertInvalid("max_sections", "/changes/0") { cloak.act(alice, vault) { write(node, "more") } }
        cloak.act(alice, vault) { write(node) }
        cloak.act(alice, vault) {
            erase(node)
            write(node, "more")
        }
        cloak.act(alice, vault) { deleteNode(node) }
    }

    @Test
    fun `a vault that stored all it may takes no new name, but every rewrite and deletion`() {
        cloak.act(alice, vault) { write(node, "gone") }
        cloak.act(alice, vault) { erase(node, "gone") }
        cloak.sql("update cloak.vaults set stored_entry_count = ${Limits.MAX_STORED_ENTRIES_PER_VAULT} where id = '${vault.value}'")

        assertInvalid("max_stored_entries", "/changes/0") { cloak.act(alice, vault) { erase(node, "new") } }
        assertInvalid("max_stored_entries", "/changes/0") { cloak.act(alice, vault) { createNode() } }
        cloak.act(alice, vault) { write(node, "gone") }
        cloak.act(alice, vault) { deleteNode(node) }
    }

    @Test
    fun `of two writers of one section at once, one is refused`() {
        val requests = listOf(alice, bob).map { writer -> TestAction(cloak.server, writer, vault).apply { write(node) } }

        val outcomes = race(requests.map { request -> { request.apply() } })

        assertEquals(setOf(null, CloakErrorCode.VAULT_CHANGED), outcomes.toSet())
        assertEquals(2, sections().getValue("general").header.dataVersion)
    }

    @Test
    fun `of two creations of one node at once, one is refused`() {
        val id = NodeId(Uuid.random())
        val requests = listOf(alice, bob).map { writer -> TestAction(cloak.server, writer, vault).apply { createNode(id) } }

        assertEquals(setOf(null, CloakErrorCode.ALREADY_EXISTS), race(requests.map { request -> { request.apply() } }).toSet())
    }
}
