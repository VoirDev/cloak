package dev.voir.cloak.server.changes

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.assertInvalid
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.race
import dev.voir.cloak.server.testing.TestAction
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.uuid.Uuid

/** Creating, accepting and deleting a vault, and what every request to one has to keep to. */
class VaultChangesTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()

    /** A request of [author] to [vault], built and not sent. */
    private fun request(author: TestClient, vault: VaultId, build: TestAction.() -> Unit) = TestAction(cloak.server, author, vault).apply(build)

    @Test
    fun `creates a vault with its owner, first key, log entry and acceptance`() {
        val action = request(alice, VaultId(Uuid.random())) { create(VaultKind.PERSONAL) }

        val changed = action.apply()

        val view = cloak.view(alice, action.vault)
        assertEquals(changed.logHeadHash to 1L, view.logHeadHash to view.logSeq)
        assertEquals(0, changed.lastChangeSeq)
        assertEquals(VaultKind.PERSONAL to Role.OWNER, view.kind to view.role)
        assertTrue(view.accepted)
        assertEquals(1 to 1, view.keyVersion to view.envelopeUserKeyVersion)
        assertEquals(alice.id, view.createdByUserId)
        assertEquals(LogEntryKind.VAULT_CREATED, cloak.server.vaults.log(alice.id, action.vault).items.single().input.kind)
    }

    @Test
    fun `a vault may be created with members and content in one request`() {
        val vault = VaultId(Uuid.random())

        cloak.act(alice, vault) {
            create()
            add(bob.keys, Role.VIEWER)
            createNode()
        }

        assertEquals(2, cloak.view(bob, vault).logSeq)
        assertEquals(1, cloak.server.sections.headers(alice.id, vault).items.size)
    }

    @Test
    fun `a taken id, an acceptance of another head and a forged one are refused`() {
        val vault = cloak.vault(alice)
        assertCloakError(CloakErrorCode.ALREADY_EXISTS) { cloak.act(alice, vault) { create() } }
        assertCloakError(CloakErrorCode.ALREADY_EXISTS) { cloak.act(bob, vault) { create() } }

        val action = request(alice, VaultId(Uuid.random())) { create() }
        val create = action.changes.single() as CloakChange.CreateVault
        fun send(change: CloakChange) = cloak.server.vaults.apply(alice.id, action.vault, listOf(change))
        assertInvalid("head", "/changes/0/acceptance/logSeq") { send(create.copy(acceptance = create.acceptance.copy(logSeq = 2))) }
        assertCloakError(CloakErrorCode.BAD_SIGNATURE) { send(create.copy(acceptance = create.acceptance.copy(signature = TestBlobs.blob(65)))) }
        assertInvalid("absent", "#/path/vaultId") { cloak.act(alice, VaultId(Uuid.NIL)) { create() } }
    }

    @Test
    fun `racing creations of one id store one vault`() {
        val vault = VaultId(Uuid.random())
        val requests = List(6) { cloak.user() }.map { user -> request(user, vault) { create() } }

        val outcomes = race(requests.map { request -> { request.apply() } })

        assertEquals(1, outcomes.count { it == null }, "$outcomes")
        assertEquals(5, outcomes.count { it == CloakErrorCode.ALREADY_EXISTS }, "$outcomes")
    }

    @Test
    fun `a request applies whole or not at all, each change on what the ones before it left`() {
        val vault = cloak.vault(alice)

        val refusal = assertCloakError(CloakErrorCode.LOG_REJECTED) {
            cloak.act(alice, vault) {
                add(bob.keys, Role.EDITOR)
                add(cloak.user().keys, Role.OWNER)
            }
        }

        assertEquals(1 to vault, refusal.change to refusal.vaultId)
        assertEquals(1, cloak.view(alice, vault).logSeq)
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.vaults.log(bob.id, vault) }
    }

    @Test
    fun `changes stand where they may`() {
        val vault = cloak.vault(alice)
        fun send(changes: List<CloakChange>) = cloak.server.vaults.apply(alice.id, vault, changes)
        val create = request(alice, vault) { create() }.changes
        val rotate = request(alice, vault) { rotate() }.changes
        val delete = request(alice, vault) { delete() }.changes
        val write = request(alice, vault) { createNode() }.changes

        assertInvalid("size", "/changes") { send(emptyList()) }
        assertInvalid("max_changes", "/changes") { send(List(Limits.MAX_CHANGES_PER_REQUEST + 1) { write.single() }) }
        assertInvalid("position", "/changes/1/type") { send(write + create) }
        assertInvalid("position", "/changes/0/type") { send(rotate + write) }
        assertInvalid("position", "/changes/1/type") { send(write + rotate) }
        assertInvalid("position", "/changes/0/type") { send(delete + write) }
        assertInvalid("log_mismatch", "/changes/0/log/kind") {
            send(listOf(CloakChange.AppendEntry((rotate.single() as CloakChange.RotateVault).log)))
        }
    }

    @Test
    fun `an entry signed for an old head is refused, and two at once give one`() {
        val vault = cloak.vault(alice).also { cloak.join(alice, it, bob, Role.ADMIN) }
        val people = List(2) { cloak.user() }
        val requests = listOf(alice, bob).zip(people) { admin, person -> request(admin, vault) { add(person.keys, Role.VIEWER) } }

        val outcomes = race(requests.map { request -> { request.apply() } })

        assertEquals(setOf(null, CloakErrorCode.VAULT_CHANGED), outcomes.toSet())
        val late = requests[outcomes.indexOf(CloakErrorCode.VAULT_CHANGED)]
        assertEquals(0, assertCloakError(CloakErrorCode.VAULT_CHANGED) { late.apply() }.change)
    }

    @Test
    fun `an invited person accepts or leaves, and changes nothing else`() {
        val vault = cloak.vault(alice).also { cloak.invite(alice, it, bob, Role.ADMIN) }

        assertFalse(cloak.view(bob, vault).accepted)
        for (build in listOf<TestAction.() -> Unit>({ rotate() }, { add(cloak.user().keys, Role.VIEWER) }, { setRole(alice.keys, Role.VIEWER) })) {
            assertCloakError(CloakErrorCode.NOT_ACCEPTED) { request(bob, vault, build).apply() }
        }

        cloak.act(bob, vault) { accept() }
        assertTrue(cloak.view(bob, vault).accepted)
        cloak.act(bob, vault) { remove(bob.keys) }
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.act(bob, vault) { changes += request(alice, vault) { accept() }.changes } }
    }

    @Test
    fun `an acceptance names a head since the person joined, and one that stands is kept`() {
        val vault = cloak.vault(alice)
        val before = request(alice, vault) { head() }.head()
        cloak.invite(alice, vault, bob)

        assertInvalid("head", "/changes/0/acceptance/logSeq") {
            cloak.act(bob, vault) { changes += CloakChange.AcceptVault(bob.vaultAcceptance(vault, before.seq, before.hash)) }
        }
        assertInvalid("head", "/changes/0/acceptance/logSeq") {
            cloak.act(bob, vault) { changes += CloakChange.AcceptVault(bob.vaultAcceptance(vault, 9, before.hash)) }
        }
        cloak.act(bob, vault) { accept() }
        cloak.act(alice, vault) { add(cloak.user().keys, Role.VIEWER) }
        cloak.act(bob, vault) { accept() }

        assertEquals(2, cloak.view(bob, vault).acceptance?.logSeq)
    }

    @Test
    fun `a person accepts at most so many vaults, and deleting one makes room`() {
        val vault = cloak.vault(alice)
        val other = cloak.vault(bob).also { cloak.invite(bob, it, alice) }
        cloak.sql(
            """
            with made as (
                insert into cloak.vaults (id, kind, key_version, log_seq, log_head_hash, change_seq, live_section_count, stored_entry_count,
                    created_by_user_id, created_at)
                select gen_random_uuid(), kind, 1, 1, log_head_hash, 0, 0, 0, created_by_user_id, created_at
                from cloak.vaults, generate_series(1, ${Limits.MAX_ACCEPTED_VAULTS - 1}) where id = '${vault.value}' returning id
            )
            insert into cloak.vault_members (vault_id, user_id, role, user_key_version, keys_digest, acceptance_log_seq, acceptance_key_version,
                acceptance_signature, accepted_at)
            select made.id, user_id, role, user_key_version, keys_digest, 1, 1, acceptance_signature, accepted_at
            from cloak.vault_members, made where vault_id = '${vault.value}'
            """.trimIndent(),
        )

        assertCloakError(CloakErrorCode.TOO_MANY_VAULTS) { cloak.vault(alice) }
        assertCloakError(CloakErrorCode.TOO_MANY_VAULTS) { cloak.act(alice, other) { accept() } }
        cloak.act(alice, vault) { delete() }
        cloak.act(alice, other) { accept() }
    }

    @Test
    fun `only the owner deletes a vault, which keeps its log and members and takes nothing more`() {
        val vault = cloak.vault(alice).also { cloak.join(alice, it, bob, Role.ADMIN) }
        cloak.act(bob, vault) { createNode() }
        assertCloakError(CloakErrorCode.ROLE_REQUIRED) { cloak.act(bob, vault) { delete() } }

        cloak.act(alice, vault) { delete() }

        val view = cloak.view(bob, vault)
        assertTrue(view.deleted)
        assertEquals(3, cloak.server.vaults.log(bob.id, vault).items.size)
        for (table in listOf("vault_keys", "vault_envelopes", "sections", "node_ends", "checkpoint_leaves")) {
            assertEquals(0, cloak.number("select count(*) from cloak.$table"), table)
        }
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.sections.list(bob.id, vault) }
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.act(alice, vault) { add(cloak.user().keys, Role.VIEWER) } }
        assertEquals(emptyList(), cloak.server.vaults.list(alice.id).items)
    }

    @Test
    fun `a vault is hidden from everyone who is not in it, and a stranger learns nothing`() {
        val vault = cloak.vault(alice)
        val action = request(alice, vault) { createNode() }

        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.vaults.apply(bob.id, vault, action.changes) }
        assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.vaults.apply(bob.id, VaultId(Uuid.random()), action.changes) }
        assertCloakError(CloakErrorCode.IDENTITY_REQUIRED) { cloak.server.vaults.apply(TestClient().id, vault, action.changes) }
    }

    @Test
    fun `a second request of a person to a vault at the same time is told to wait, and others are not`() {
        val vault = cloak.vault(alice).also { cloak.join(alice, it, bob) }
        val mine = request(alice, vault) { createNode() }
        val more = request(alice, vault) { createNode() }
        val theirs = request(bob, vault) { createNode() }
        val elsewhere = cloak.vault(alice)

        cloak.dataSource.connection.use { holder ->
            holder.autoCommit = false
            holder.createStatement().use { it.execute("select 1 from cloak.vaults where id = '${vault.value}' for update") }
            val waiting = Thread { mine.apply() }.apply { start() }
            cloak.awaitBlocked(1)

            assertCloakError(CloakErrorCode.BUSY) { more.apply() }
            cloak.act(alice, elsewhere) { createNode() }
            val other = Thread { theirs.apply() }.apply { start() }
            cloak.awaitBlocked(2)
            holder.rollback()
            listOf(waiting, other).forEach(Thread::join)
        }

        assertEquals(2, cloak.server.sections.headers(alice.id, vault).items.size)
        more.apply()
    }

    @Test
    fun `an admin who invites somebody again never blocks with that person accepting`() {
        val vault = cloak.vault(alice).also { cloak.invite(alice, it, bob) }
        val again = request(alice, vault) {
            remove(bob.keys)
            add(bob.keys, Role.VIEWER)
        }
        val acceptance = request(bob, vault) { accept() }

        val outcomes = cloak.dataSource.connection.use { holder ->
            holder.autoCommit = false
            holder.createStatement().use { it.execute("select 1 from cloak.vaults where id = '${vault.value}' for update") }
            Executors.newFixedThreadPool(2).use { pool ->
                val first = pool.submit<Result<*>> { runCatching { again.apply() } }
                cloak.awaitBlocked(1)
                // Bob's request holds his identity and waits for the vault, which Alice's gets first.
                val second = pool.submit<Result<*>> { runCatching { acceptance.apply() } }
                cloak.awaitBlocked(2)
                holder.rollback()
                listOf(first, second).map { it.get(30, TimeUnit.SECONDS).exceptionOrNull() as CloakException? }
            }
        }

        assertEquals(listOf(null, CloakErrorCode.VALIDATION_FAILED), outcomes.map { it?.code })
    }
}
