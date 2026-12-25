package dev.voir.cloak.server.identity

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.assertInvalid
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.race
import dev.voir.cloak.server.testing.TestAction
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.testing.TestProtocol
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.domain.VaultKind
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.io.bytestring.ByteString

/** Replacing keys, telling each vault about the new ones, and ending the other sign-ins. */
class KeyReplacementTest {
    private val cloak = CloakFixture()
    private val alice = cloak.user()
    private val bob = cloak.user()
    private val vault = cloak.vault(alice).also { cloak.join(alice, it, bob) }

    @Test
    fun `stores the new version, whatever vaults the person is in, and counts credentials anew`() {
        cloak.server.identity.updateCredentials(alice.id, cloak.credentialsChange(alice, 1))

        cloak.replaceKeys(alice)

        val identity = cloak.server.identity.get(alice.id)
        assertEquals(alice.keys to 1, identity.keys to identity.credentialsVersion)
        val statements = cloak.server.identity.userKeys(bob.id, listOf(alice.id)).items.single().versions
        assertEquals(listOf(1, 2), statements.map { it.keys.keyVersion })
        assertFalse(cloak.view(alice, vault).accepted)
        assertEquals(listOf(vault), cloak.server.vaults.list(alice.id).items.map { it.id })
        assertTrue(cloak.server.vaults.list(alice.id, pending = true).items.isEmpty())
    }

    @Test
    fun `the vault counts the new keys once its log has them, one vault at a time`() {
        val personal = cloak.vault(alice, VaultKind.PERSONAL)
        cloak.replaceKeys(alice)

        assertInvalid("head", "/changes/0/acceptance/logSeq") { cloak.act(alice, vault) { accept() } }
        cloak.act(alice, vault) {
            record()
            accept()
            createNode()
        }

        assertTrue(cloak.view(alice, vault).accepted)
        assertFalse(cloak.view(alice, personal).accepted)
        cloak.act(alice, personal) {
            record()
            delete()
        }
        assertCloakError(CloakErrorCode.IDENTITY_VERSION_CONFLICT) { cloak.act(alice, vault) { record() } }
    }

    @Test
    fun `the vault stays readable, and its sealed keys come for both versions`() {
        cloak.act(bob, vault) { createNode() }
        cloak.replaceKeys(alice)
        assertEquals(1, cloak.server.sections.list(alice.id, vault).items.size)

        cloak.act(alice, vault) { record() }
        cloak.act(alice, vault) { rotate(listOf(alice.keys, bob.keys), checkpointOfAll()) }

        assertEquals(listOf(listOf(1), listOf(2)), cloak.server.vaults.keys(alice.id, vault).map { key -> key.envelopes.map { it.userKeyVersion } })
    }

    /** The checkpoint over everything stored. */
    private fun TestAction.checkpointOfAll(): ByteString {
        val leaves = cloak.server.sections.headers(author.id, vault).items.map {
            CheckpointLeaf(it.section.nodeId, it.section.sectionName, it.dataVersion, it.writeHash)
        }
        return TestProtocol.checkpoint(leaves)
    }

    @Test
    fun `replaced keys sign nothing any more, anywhere`() {
        val old = alice.device()
        cloak.replaceKeys(alice)

        val refusal = assertCloakError(CloakErrorCode.IDENTITY_VERSION_CONFLICT) { cloak.vault(old) }

        assertEquals(2, refusal.currentVersion)
        val late = old.device()
        for (attempt in listOf<() -> Unit>(
            { cloak.server.identity.delete(old.id, old.deleteIdentity(cloak.soon())) },
            { cloak.server.identity.replaceKeys(late.id, late.replaceKeys(cloak.soon())) {} },
            { cloak.act(old, vault) { accept() } },
            { cloak.act(old, vault) { remove(old.keys) } },
        )) {
            assertCloakError(CloakErrorCode.IDENTITY_VERSION_CONFLICT, attempt)
        }
    }

    @Test
    fun `refuses statements out of their time or not signed by the new key and the old recovery key`() {
        val now = cloak.clock.now.epochSeconds
        fun send(notAfter: Long) = cloak.server.identity.replaceKeys(bob.id, bob.device().replaceKeys(notAfter)) {}
        assertInvalid("expired", "/notAfter") { send(now - 1) }
        assertInvalid("maximum", "/notAfter") { send(now + 601) }

        val command = bob.device().replaceKeys(cloak.soon())
        for (forged in listOf(
            command.copy(signature = TestBlobs.blob(65)),
            command.copy(recoverySignature = command.signature),
            command.copy(replacementSignature = command.signature),
            command.copy(notAfter = command.notAfter - 1),
        )) {
            assertCloakError(CloakErrorCode.BAD_SIGNATURE) { cloak.server.identity.replaceKeys(bob.id, forged) {} }
        }
        assertInvalid("public_key", "/signingPublicKey") {
            cloak.server.identity.replaceKeys(bob.id, command.copy(signingPublicKey = ByteString(ByteArray(32)))) {}
        }
        assertEquals(1, cloak.server.identity.get(bob.id).keys.keyVersion)
    }

    @Test
    fun `an identity has at most 100 key versions`() {
        cloak.sql(
            "update cloak.vault_members set user_key_version = 1; delete from cloak.vaults; " +
                "update cloak.identity_keys set key_version = 100, previous_keys_digest = sha256('x'), recovery_signature = signature " +
                "where user_id = '${bob.id.value}'; " +
                "update cloak.identities set key_version = 100 where user_id = '${bob.id.value}'",
        )
        val bundle = TestBlobs.blob(BUNDLE_OF_VERSION_101)
        val command = bob.device().replaceKeys(cloak.soon()).copy(expectedKeyVersion = 100, privateKeyBundle = bundle, recoveryKeyBundle = bundle)

        assertInvalid("max_key_versions", "/expectedKeyVersion") { cloak.server.identity.replaceKeys(bob.id, command) {} }
    }

    @Test
    fun `other sign-ins are ended once the new keys are stored, and a failure leaves them replaced`() {
        val seen = mutableListOf<Int>()
        fun replace(user: TestClient, end: Runnable) = cloak.server.identity.replaceKeys(user.id, user.replaceKeys(cloak.soon()), end)

        val old = alice.device()
        replace(alice) { seen += cloak.server.identity.get(alice.id).keys.keyVersion }
        assertEquals(listOf(2), seen)
        assertCloakError(CloakErrorCode.IDENTITY_VERSION_CONFLICT) {
            replace(old) { seen += 0 }
        }
        assertEquals(listOf(2), seen)

        assertEquals(2, replace(bob) { error("the host's session store is down") }.keys.keyVersion)
        assertEquals(2, cloak.server.identity.get(bob.id).keys.keyVersion)
    }

    @Test
    fun `of two replacements at once, one holds`() {
        val commands = List(2) { bob.device().replaceKeys(cloak.soon()) }

        val outcomes = race(commands.map { command -> { cloak.server.identity.replaceKeys(bob.id, command) {} } })

        assertEquals(setOf(null, CloakErrorCode.IDENTITY_VERSION_CONFLICT), outcomes.toSet())
    }

    @Test
    fun `a replacement racing acceptances never lets one with older keys stand`() {
        repeat(5) {
            val person = cloak.user()
            val vaults = List(3) { cloak.vault(bob).also { id -> cloak.invite(bob, id, person) } }
            val old = person.device()

            race(vaults.map { id -> { cloak.act(old, id) { accept() } } } + { cloak.replaceKeys(person) })

            assertEquals(emptyList(), cloak.server.vaults.list(person.id).items)
        }
    }

    /** Sizes. */
    private companion object {
        /** A bundle of key version 101. */
        const val BUNDLE_OF_VERSION_101 = 138 + 32 * 100
    }
}
