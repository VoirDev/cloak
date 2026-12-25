package dev.voir.cloak.server.vault

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.protocol.Merkle
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestProtocol
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertNotNull
import kotlin.uuid.Uuid
import kotlinx.io.bytestring.ByteString

/** Checkpoints as stored and listed (`PROTOCOL.md` §7.6), up to a full vault. */
class CheckpointReadsTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()
    private val vault = cloak.vault(alice)

    /** Stores [count] sections of nodes of their own. */
    private fun store(count: Int) = cloak.storeSections(vault, alice, List(count) { NodeId(Uuid.random()) to "general" })

    /** Rotates over [leaves] and returns the entry's `seq`. */
    private fun checkpoint(leaves: List<CheckpointLeaf>): Long {
        cloak.act(alice, vault) { rotate(listOf(alice.keys), TestProtocol.checkpoint(leaves)) }
        return cloak.view(alice, vault).logSeq
    }

    /** The signed root of a checkpoint. */
    private fun root(seq: Long): ByteString =
        assertNotNull(cloak.server.vaults.log(alice.id, vault, afterSeq = seq - 1, limit = 1).items.single().input.checkpoint)

    /** Reads a checkpoint's leaves page by page. */
    private fun readAll(seq: Long, limit: Int): List<CheckpointLeaf> =
        generateSequence(cloak.server.vaults.checkpointLeaves(alice.id, vault, seq, limit = limit)) { page ->
            page.nextCursor?.let { cloak.server.vaults.checkpointLeaves(alice.id, vault, seq, it, limit) }
        }.flatMap { it.leaves }.toList()

    private fun spans() = cloak.number("select count(*) from cloak.checkpoint_leaves")

    /** Moves one section on to its next write. */
    private fun rewrite(leaf: CheckpointLeaf): CheckpointLeaf {
        val next = leaf.copy(dataVersion = leaf.dataVersion + 1, writeHash = TestBlobs.random(32))
        cloak.sql(
            "update cloak.sections set data_version = ${next.dataVersion}, previous_write_hash = write_hash, " +
                "write_hash = decode('${next.writeHash.toByteArray().joinToString("") { "%02x".format(it) }}', 'hex'), " +
                "change_seq = (select change_seq + 1 from cloak.vaults where id = '${vault.value}') " +
                "where vault_id = '${vault.value}' and node_id = '${leaf.nodeId.value}' and section_name = '${leaf.sectionName.value}'; " +
                "update cloak.vaults set change_seq = change_seq + 1 where id = '${vault.value}'",
        )
        return next
    }

    @Test
    fun `every checkpoint reads back as the writes it was signed over`() {
        val random = Random(20_261_106)
        var current = store(40)
        val history = LinkedHashMap<Long, List<CheckpointLeaf>>()

        repeat(12) {
            val changed = current.shuffled(random).take(random.nextInt(0, 6)).toSet()
            current = (current.map { if (it in changed) rewrite(it) else it } + store(random.nextInt(0, 3))).sortedWith(Merkle.sectionOrder)
            history[checkpoint(current)] = current
        }

        for ((seq, expected) in history) {
            assertEquals(expected, readAll(seq, 17), "checkpoint $seq")
            assertEquals(root(seq), Merkle.root(expected))
        }
    }

    @Test
    fun `checkpoints that change nothing store nothing, and a change stores one span`() {
        val leaves = store(200)
        checkpoint(leaves)
        repeat(3) { checkpoint(leaves) }
        assertEquals(200, spans())

        checkpoint(leaves.drop(1) + rewrite(leaves.first()))

        assertEquals(201, spans())
    }

    @Test
    fun `a checkpoint whose stored leaves do not read back as signed is never committed`() {
        val leaves = store(5)
        val head = cloak.view(alice, vault)
        // Stands in for a bug of the span bookkeeping: every stored leaf is altered on its way in.
        cloak.sql(
            """
            create function cloak.corrupt_leaf() returns trigger language plpgsql as
            $$ begin new.data_version := new.data_version + 1; return new; end $$;
            create trigger corrupt_leaf before insert on cloak.checkpoint_leaves
            for each row execute function cloak.corrupt_leaf();
            """.trimIndent(),
        )

        assertFails { checkpoint(leaves) }

        assertEquals(head, cloak.view(alice, vault))
        assertEquals(0, spans())
    }

    @Test
    fun `only members who accepted read a checkpoint, and only one there is`() {
        val seq = checkpoint(store(1))

        for (unknown in listOf(1L, 999L)) {
            assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.vaults.checkpointLeaves(alice.id, vault, unknown) }
        }
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.vaults.checkpointLeaves(bob.id, vault, seq) }
        cloak.invite(alice, vault, bob)
        assertCloakError(CloakErrorCode.NOT_ACCEPTED) { cloak.server.vaults.checkpointLeaves(bob.id, vault, seq) }
    }

    @Test
    fun `a cursor continues its own checkpoint only, and an empty one has no leaves`() {
        val empty = checkpoint(emptyList())
        assertEquals(0, cloak.server.vaults.checkpointLeaves(alice.id, vault, empty).size)
        val leaves = store(3)
        val seq = checkpoint(leaves)
        val cursor = assertNotNull(cloak.server.vaults.checkpointLeaves(alice.id, vault, seq, limit = 2).nextCursor)
        val next = checkpoint(leaves)

        for ((of, with) in listOf(next to cursor, seq to "nope!")) {
            assertCloakError(CloakErrorCode.VALIDATION_FAILED) { cloak.server.vaults.checkpointLeaves(alice.id, vault, of, with) }
        }
        assertCloakError(CloakErrorCode.VALIDATION_FAILED) { cloak.server.vaults.checkpointLeaves(alice.id, vault, seq, limit = 1_001) }
    }

    @Test
    fun `a full vault rotates, reads back and is deleted within the default time limits`() {
        val leaves = store(Limits.MAX_SECTIONS_PER_VAULT)
        checkpoint(leaves)
        val second = checkpoint(leaves)

        assertEquals(leaves, readAll(second, 1_000))
        cloak.act(alice, vault) { delete() }

        assertEquals(0, spans())
        assertEquals(0, cloak.number("select count(*) from cloak.sections"))
    }
}
