package dev.voir.cloak.server.changes

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.assertInvalid
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.race
import dev.voir.cloak.server.testing.TestAction
import dev.voir.cloak.server.testing.TestProtocol
import dev.voir.cloak.server.vault.domain.Role
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Rotating a vault's key over a checkpoint of what is stored. */
class KeyRotationTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()
    private val vault = cloak.vault(alice).also { cloak.join(alice, it, bob) }

    @Test
    fun `seals the new key to every member, invited ones too, over what is stored`() {
        val vera = cloak.user().also { cloak.invite(alice, vault, it) }
        val kept = cloak.act(bob, vault) { write(createNode(), "login") }
        val general = cloak.server.sections.headers(alice.id, vault).items.first { it.section.sectionName.value == "general" }
        val gone = cloak.act(alice, vault) { createNode() }
        cloak.act(alice, vault) { deleteNode(gone) }
        cloak.act(bob, vault) { erase(general.section.nodeId, "general") }

        cloak.act(alice, vault) { rotate(listOf(alice.keys, bob.keys, vera.keys), TestProtocol.checkpoint(listOf(kept))) }

        assertEquals(2, cloak.view(vera, vault).keyVersion)
        val page = cloak.server.vaults.checkpointLeaves(bob.id, vault, seq = 4)
        assertEquals(listOf(kept) to 1, page.leaves to page.size)
        cloak.act(bob, vault) { createNode() }
        assertCloakError(CloakErrorCode.VAULT_CHANGED) { cloak.act(bob, vault) { createNode2(vaultKeyVersion = 1) } }
    }

    /** Creates a node under another version of the vault key. */
    private fun TestAction.createNode2(vaultKeyVersion: Int) {
        createNode()
        val write = changes.single() as CloakChange.WriteSection
        changes[0] = write.copy(input = write.input.copy(vaultKeyVersion = vaultKeyVersion))
    }

    @Test
    fun `a rotation for other members or writes is refused with what it takes to build the next one`() {
        val vera = cloak.user().also { cloak.join(alice, vault, it, Role.VIEWER) }
        val stranger = cloak.user()
        cloak.act(alice, vault) { createNode() }
        val seen = cloak.act(alice, vault) { rotateNothing() }
        val leaf = cloak.act(bob, vault) { write(createNode(), "login") }
        val old = bob.keys
        cloak.replaceKeys(bob)

        val refusal = assertCloakError(CloakErrorCode.VAULT_CHANGED) {
            cloak.act(alice, vault) { rotate(listOf(alice.keys, old, stranger.keys), throughChangeSeq = seen) }
        }

        assertEquals(listOf(bob.id, vera.id, stranger.id).sortedBy { it.value }, refusal.userIds)
        val changes = checkNotNull(refusal.changes)
        assertEquals(listOf("general", "login"), changes.items.map { it.section.sectionName.value })
        assertEquals(leaf.writeHash, changes.items.last().writeHash)
        assertEquals(3L to 3L, changes.throughChangeSeq to changes.lastChangeSeq)
        assertEquals(1, cloak.view(alice, vault).keyVersion)
    }

    /** The last change of the vault, which a client has read up to. */
    private fun TestAction.rotateNothing(): Long {
        accept()
        return cloak.server.sections.headers(alice.id, vault).lastChangeSeq
    }

    @Test
    fun `a rotation signed for an old head says nothing about its content`() {
        val stale = TestAction(cloak.server, alice, vault).apply { rotate(listOf(alice.keys)) }
        cloak.act(alice, vault) { setRole(bob.keys, Role.VIEWER) }

        val refusal = assertCloakError(CloakErrorCode.VAULT_CHANGED) { stale.apply() }

        assertNull(refusal.changes)
        assertEquals(emptyList(), refusal.userIds)
    }

    @Test
    fun `nothing is sealed to a deleted member, and the newest keys of the others count`() {
        cloak.server.identity.erase(bob.hostUserId)
        val vera = cloak.user().also { cloak.join(alice, vault, it) }
        cloak.replaceKeys(vera)

        val both = listOf(alice.keys, vera.keys)
        assertEquals(listOf(bob.id), assertCloakError(CloakErrorCode.VAULT_CHANGED) { cloak.act(alice, vault) { rotate(both + bob.keys) } }.userIds)
        cloak.act(alice, vault) { rotate(both) }

        assertEquals(2 to 2, cloak.view(vera, vault).let { it.keyVersion to it.envelopeUserKeyVersion })
    }

    @Test
    fun `the earlier key it wraps is one there was, or none`() {
        fun rotate(change: (CloakChange.RotateVault) -> CloakChange.RotateVault) = cloak.act(alice, vault) {
            rotate(listOf(alice.keys, bob.keys))
            changes[0] = change(changes.single() as CloakChange.RotateVault)
        }

        assertInvalid("maximum", "/changes/0/previousVersion") { rotate { it.copy(previousVersion = 2) } }
        assertInvalid("previous_version", "/changes/0/previousWrappedKey") { rotate { it.copy(previousVersion = 0) } }
        assertInvalid("previous_version", "/changes/0/previousWrappedKey") { rotate { it.copy(previousWrappedKey = null) } }
        rotate { it.copy(previousVersion = 0, previousWrappedKey = null) }

        assertEquals(listOf(0, 0), cloak.server.vaults.keys(alice.id, vault).map { it.previousVersion })
    }

    @Test
    fun `an editor does not rotate`() {
        assertEquals(Role.ADMIN, assertCloakError(CloakErrorCode.ROLE_REQUIRED) { cloak.act(bob, vault) { rotate(listOf(alice.keys, bob.keys)) } }.role)
    }

    @Test
    fun `a write and a rotation at once never leave a write outside the checkpoint`() {
        val rotation = TestAction(cloak.server, alice, vault).apply { rotate(listOf(alice.keys, bob.keys)) }
        val write = TestAction(cloak.server, bob, vault).apply { createNode() }

        val (rotated, written) = race(listOf({ rotation.apply() }, { write.apply() }))

        assertTrue((rotated == null) != (written == null), "$rotated, $written")
        assertEquals(CloakErrorCode.VAULT_CHANGED, rotated ?: written)
    }

    @Test
    fun `a member who replaces their keys while the vault rotates never holds it up`() {
        val rotation = TestAction(cloak.server, alice, vault).apply { rotate(listOf(alice.keys, bob.keys)) }
        val replacement = bob.replaceKeys(cloak.soon())

        val (rotated, replaced) = race(listOf({ rotation.apply() }, { cloak.server.identity.replaceKeys(bob.id, replacement) {} }))

        assertNull(replaced)
        assertTrue(rotated == null || rotated == CloakErrorCode.VAULT_CHANGED, "$rotated")
    }
}
