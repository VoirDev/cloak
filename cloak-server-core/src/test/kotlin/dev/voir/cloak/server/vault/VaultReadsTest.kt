package dev.voir.cloak.server.vault

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.assertInvalid
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultLogQuery
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.uuid.Uuid

/** Reading vaults, their logs and keys, page by page. */
class VaultReadsTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()

    @Test
    fun `lists the caller's vaults newest first, page by page, each once`() {
        val ids = List(5) {
            if (it != 2) cloak.clock.advance(1.seconds)
            cloak.vault(alice)
        }

        val pages = generateSequence(cloak.server.vaults.list(alice.id, PageRequest(limit = 2))) { page ->
            page.nextCursor?.let { cloak.server.vaults.list(alice.id, PageRequest(limit = 2, cursor = it)) }
        }.toList()

        assertEquals(listOf(2, 2, 1), pages.map { it.items.size })
        assertEquals(ids.toSet(), pages.flatMap { it.items }.map { it.id }.toSet())
        assertEquals(listOf(ids[4], ids[3]), pages.first().items.map { it.id })
        assertCloakError(CloakErrorCode.VALIDATION_FAILED) { cloak.server.vaults.list(alice.id, PageRequest(cursor = "nope!")) }
    }

    @Test
    fun `lists accepted vaults and those that wait for an acceptance apart`() {
        val accepted = cloak.vault(alice).also { cloak.join(alice, it, bob) }
        val invited = cloak.vault(alice).also { cloak.invite(alice, it, bob) }

        assertEquals(listOf(accepted), cloak.server.vaults.list(bob.id).items.map { it.id })
        assertEquals(listOf(invited), cloak.server.vaults.list(bob.id, pending = true).items.map { it.id })
    }

    @Test
    fun `whoever has no identity has no vaults`() {
        val vault = cloak.vault(alice)
        val stranger = TestClient().id

        assertEquals(emptyList(), cloak.server.vaults.list(stranger).items)
        for (read in listOf<() -> Any>(
            { cloak.server.vaults.log(stranger, vault) },
            { cloak.server.vaults.keys(stranger, vault) },
            { cloak.server.sections.list(stranger, vault) },
        )) {
            assertCloakError(CloakErrorCode.NOT_FOUND) { read() }
        }
    }

    @Test
    fun `pages the log from where the reader is, up to the head`() {
        val vault = cloak.vault(alice)
        repeat(3) {
            cloak.act(alice, vault) { add(bob.keys, Role.VIEWER) }
            cloak.act(alice, vault) { remove(bob.keys) }
        }

        val first = cloak.server.vaults.log(alice.id, vault, limit = 3)
        val rest = cloak.server.vaults.log(alice.id, vault, afterSeq = 3)

        assertEquals(listOf(1L, 2L, 3L), first.items.map { it.input.seq })
        assertEquals(listOf(4L, 5L, 6L, 7L), rest.items.map { it.input.seq })
        assertEquals(7, first.headSeq)
        assertTrue(cloak.server.vaults.log(alice.id, vault, afterSeq = 99).items.isEmpty())
        assertInvalid("minimum", "#/query/afterSeq") { cloak.server.vaults.log(alice.id, vault, afterSeq = 0) }
    }

    @Test
    fun `reads several vaults with what is new in their logs, hiding those of others`() {
        val vaults = List(2) { cloak.vault(alice) }
        val foreign = cloak.vault(bob)
        cloak.act(alice, vaults[1]) { rotate() }
        val unknown = VaultId(Uuid.random())

        val items = cloak.server.vaults.getMany(
            alice.id,
            listOf(VaultLogQuery(vaults[1], 1), VaultLogQuery(foreign, null), VaultLogQuery(vaults[0], null), VaultLogQuery(unknown, null)),
        )

        assertEquals(listOf(vaults[1], foreign, vaults[0], unknown), items.map { it.vaultId })
        assertEquals(listOf(2L), assertNotNull(items[0].log).items.map { it.input.seq })
        assertEquals(listOf(1L), assertNotNull(items[2].log).items.map { it.input.seq })
        for (hidden in listOf(items[1], items[3])) {
            assertNull(hidden.vault)
            assertNull(hidden.log)
        }
        assertCloakError(CloakErrorCode.VALIDATION_FAILED) { cloak.server.vaults.getMany(alice.id, List(2) { VaultLogQuery(foreign, null) }) }
    }

    @Test
    fun `keys page from the versions asked, each with what was sealed to the caller`() {
        val vault = cloak.vault(alice).also { cloak.join(alice, it, bob, Role.VIEWER) }
        repeat(3) { cloak.act(alice, vault) { rotate(listOf(alice.keys, bob.keys)) } }

        val first = cloak.server.vaults.keys(bob.id, vault, limit = 2)
        assertEquals(listOf(1, 2), first.map { it.version })
        assertEquals(listOf(3, 4), cloak.server.vaults.keys(bob.id, vault, afterVersion = 2).map { it.version })
        assertEquals(listOf(listOf(1), listOf(1)), first.map { key -> key.envelopes.map { it.userKeyVersion } })
        assertInvalid("minimum", "#/query/afterVersion") { cloak.server.vaults.keys(bob.id, vault, afterVersion = 0) }
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.vaults.keys(cloak.user().id, vault) }
    }
}
