package dev.voir.cloak.server.identity

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.assertInvalid
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.race
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.vault.domain.OwnedVault
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.uuid.toJavaUuid

/** Deleting an identity by its user and erasing one by the host. */
class IdentityEndTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()

    private fun delete(user: TestClient) = cloak.server.identity.delete(user.id, user.deleteIdentity(cloak.soon()))

    private fun rows(table: String, vault: VaultId) =
        cloak.number("select count(*) from cloak.$table where ${if (table == "vaults") "id" else "vault_id"} = '${vault.value}'")

    /** Nothing is left of a vault but its row, which keeps the id taken. */
    private fun assertErased(vault: VaultId) {
        val left = listOf("vaults", "vault_log", "vault_members", "vault_keys", "vault_envelopes", "sections", "node_ends", "checkpoint_leaves")
        assertEquals(listOf(1L) + List(left.size - 1) { 0L }, left.map { rows(it, vault) })
        assertEquals(1, cloak.number("select count(*) from cloak.vaults where id = '${vault.value}' and deleted_at is not null"))
    }

    @Test
    fun `a user who left everyone's vaults deletes their account with the vaults of their own`() {
        val personal = cloak.vault(alice, VaultKind.PERSONAL)
        val alone = cloak.vault(alice)
        val shared = cloak.vault(bob).also { cloak.join(bob, it, alice) }
        cloak.act(alice, shared) { remove(alice.keys) }

        delete(alice)

        assertCloakError(CloakErrorCode.IDENTITY_DELETED) { cloak.server.identity.get(alice.id) }
        for (vault in listOf(personal, alone)) assertErased(vault)
        assertEquals(1, rows("vault_members", shared))
        val keys = cloak.server.identity.userKeys(bob.id, listOf(alice.id)).items.single()
        assertTrue(keys.deleted)
        assertEquals(1, keys.versions.size)
        assertCloakError(CloakErrorCode.IDENTITY_DELETED) { cloak.server.identity.register(alice.hostUserId, alice.registration()) }
        assertCloakError(CloakErrorCode.IDENTITY_DELETED) { delete(alice) }
    }

    @Test
    fun `whoever owns vaults with others or is a member of theirs cannot delete their account`() {
        val owned = cloak.vault(alice).also { cloak.invite(alice, it, bob) }
        val joined = cloak.vault(bob).also { cloak.join(bob, it, alice, Role.VIEWER) }
        cloak.vault(alice)

        val refusal = assertCloakError(CloakErrorCode.IDENTITY_IN_VAULTS) { delete(alice) }

        assertEquals(setOf(owned, joined), refusal.vaultIds.toSet())
        cloak.server.identity.get(alice.id)
    }

    @Test
    fun `an invitation holds no deletion up, and its envelope goes`() {
        val vault = cloak.vault(bob).also { cloak.invite(bob, it, alice) }

        delete(alice)

        assertEquals(2L to 1L, rows("vault_members", vault) to rows("vault_envelopes", vault))
        cloak.act(bob, vault) { remove(alice.keys) }
        cloak.act(bob, vault) { rotate() }
    }

    @Test
    fun `a vault whose other members are all deleted goes with its owner`() {
        val vault = cloak.vault(alice).also { cloak.join(alice, it, bob) }
        cloak.server.identity.erase(bob.hostUserId)

        delete(alice)

        assertErased(vault)
    }

    @Test
    fun `refuses statements out of their time, of other versions or badly signed`() {
        val now = cloak.clock.now.epochSeconds
        assertInvalid("expired", "/notAfter") { cloak.server.identity.delete(alice.id, alice.deleteIdentity(now - 1)) }
        assertInvalid("maximum", "/notAfter") { cloak.server.identity.delete(alice.id, alice.deleteIdentity(now + 601)) }
        val statement = alice.deleteIdentity(now + 600)
        for (forged in listOf(statement.copy(signature = TestBlobs.blob(65)), statement.copy(recoverySignature = statement.signature))) {
            assertCloakError(CloakErrorCode.BAD_SIGNATURE) { cloak.server.identity.delete(alice.id, forged) }
        }
        cloak.server.identity.updateCredentials(alice.id, cloak.credentialsChange(alice, 1))

        val conflict = assertCloakError(CloakErrorCode.CREDENTIALS_VERSION_CONFLICT) { cloak.server.identity.delete(alice.id, statement) }

        assertEquals(2, conflict.currentVersion)
        cloak.server.identity.delete(alice.id, alice.deleteIdentity(now + 600, credentialsVersion = 2))
    }

    @Test
    fun `the host erases a user, whose memberships stay without envelopes, and learns which vaults are left`() {
        val alone = cloak.vault(alice)
        val invited = cloak.vault(alice).also { cloak.invite(alice, it, bob) }
        val ended = cloak.vault(alice).also { cloak.act(alice, it) { delete() } }
        val endedWithBob = cloak.vault(alice).also { cloak.join(alice, it, bob) }.also { cloak.act(alice, it) { delete() } }
        val joined = cloak.vault(bob).also { cloak.join(bob, it, alice) }
        val left = setOf(owned(alone, false), owned(invited, true), owned(ended, false))

        assertEquals(left, cloak.server.identity.erase(alice.hostUserId).toSet())
        assertEquals(left, cloak.server.identity.erase(alice.hostUserId).toSet())

        assertEquals(2L to 1L, rows("vault_members", joined) to rows("vault_envelopes", joined))
        assertCloakError(CloakErrorCode.IDENTITY_DELETED) { cloak.server.vaults.list(alice.id) }
        cloak.act(bob, joined) { createNode() }
        assertTrue(cloak.server.vaults.log(bob.id, endedWithBob).items.isNotEmpty())

        assertTrue(cloak.server.vaults.erase(alone.value.toJavaUuid()))
        // A deleted vault still has its log and members.
        assertTrue(cloak.server.vaults.erase(endedWithBob.value.toJavaUuid()))
        assertEquals(left - owned(alone, false), cloak.server.identity.erase(alice.hostUserId).toSet())
    }

    @Test
    fun `a vault goes on without its erased owner`() {
        val vault = cloak.vault(alice).also { cloak.join(alice, it, bob, Role.ADMIN) }

        cloak.server.identity.erase(alice.hostUserId)

        cloak.act(bob, vault) { rotate(listOf(bob.keys)) }
        cloak.act(bob, vault) { createNode() }
    }

    @Test
    fun `the host erases a vault for everyone, once and for good`() {
        val vault = cloak.vault(alice).also { cloak.join(alice, it, bob) }
        val other = cloak.vault(alice)
        cloak.act(alice, vault) { rotate(listOf(alice.keys, bob.keys)) }
        cloak.act(alice, vault) { createNode() }

        assertEquals(listOf(true, false), List(2) { cloak.server.vaults.erase(vault.value.toJavaUuid()) })
        assertFalse(cloak.server.vaults.erase(UUID.randomUUID()))

        assertErased(vault)
        assertEquals(1, rows("vault_members", other))
        for (user in listOf(alice, bob)) {
            assertCloakError(CloakErrorCode.NOT_FOUND) { cloak.server.vaults.log(user.id, vault) }
            assertNull(cloak.server.access.role(user.hostUserId.value, vault.value.toJavaUuid()))
        }
        assertCloakError(CloakErrorCode.ALREADY_EXISTS) { cloak.act(bob, vault) { create() } }
    }

    @Test
    fun `erasing a vault that is written to leaves nothing of it`() {
        repeat(5) {
            val vault = cloak.vault(alice).also { cloak.join(alice, it, bob) }

            race(
                listOf(
                    { cloak.server.vaults.erase(vault.value.toJavaUuid()) },
                    { cloak.act(bob, vault) { createNode() } },
                    { cloak.act(alice, vault) { rotate(listOf(alice.keys, bob.keys)) } },
                ),
            )

            assertErased(vault)
        }
    }

    @Test
    fun `an erasure waits for a request that writes to the vault, and takes what it wrote`() {
        val vault = cloak.vault(alice)

        cloak.dataSource.connection.use { writer ->
            writer.autoCommit = false
            writer.createStatement().use { it.execute("select 1 from cloak.vaults where id = '${vault.value}' for update") }
            val erasure = Thread { cloak.server.vaults.erase(vault.value.toJavaUuid()) }.apply { start() }
            cloak.awaitBlocked(1)
            writer.createStatement().use {
                it.execute("insert into cloak.node_ends (vault_id, node_id, change_seq, ended_at) values ('${vault.value}', '${UUID.randomUUID()}', 1, now())")
            }
            writer.commit()
            erasure.join()
        }

        assertErased(vault)
    }

    /** What the host is told of a vault that is left. */
    private fun owned(vault: VaultId, hasOthers: Boolean) = OwnedVault(vault.value.toJavaUuid(), hasOthers)

    @Test
    fun `erasing someone who never registered changes nothing, and they can still register`() {
        val stranger = TestClient()

        cloak.server.identity.erase(stranger.hostUserId)

        cloak.server.identity.register(stranger.hostUserId, stranger.registration())
    }

    @Test
    fun `an erasure racing new vaults, invitations and a transfer names every vault it leaves`() {
        repeat(5) {
            val person = cloak.user()
            val vault = cloak.vault(person)
            val given = cloak.vault(bob).also { cloak.join(bob, it, person) }

            race(
                listOf(
                    { cloak.server.identity.erase(person.hostUserId) },
                    { cloak.vault(person) },
                    { cloak.invite(person, vault, bob) },
                    { cloak.act(bob, given) { transfer(person.keys) } },
                ),
            )

            val left = cloak.server.identity.erase(person.hostUserId)
            val owned = cloak.number("select count(*) from cloak.vault_members where role = 'owner' and user_id = '${person.id.value}'")
            assertEquals(owned, left.size.toLong())
            assertTrue(owned >= 1)
        }
    }
}
