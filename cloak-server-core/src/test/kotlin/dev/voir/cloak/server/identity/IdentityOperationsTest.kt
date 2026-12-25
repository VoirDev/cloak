package dev.voir.cloak.server.identity

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.identity.persistence.IdentityRepository
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.protocol.TestVectors
import dev.voir.cloak.server.protocol.array
import dev.voir.cloak.server.protocol.bytes
import dev.voir.cloak.server.protocol.int
import dev.voir.cloak.server.protocol.obj
import dev.voir.cloak.server.protocol.Messages
import dev.voir.cloak.server.race
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestClient
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.uuid.Uuid

/** Registration, credentials and key statements. */
class IdentityOperationsTest {
    private val cloak = CloakFixture()

    @Test
    fun `registers key version 1 with its statement`() {
        val alice = cloak.user()

        val identity = cloak.server.identity.get(alice.id)
        val keys = cloak.server.identity.userKeys(alice.id, listOf(alice.id)).items.single()

        assertEquals(alice.keys, identity.keys)
        assertEquals(alice.hostUserId, identity.hostUserId)
        assertEquals(alice.hostUserId, keys.hostUserId)
        assertEquals(1, identity.credentialsVersion)
        assertEquals(listOf(1), keys.versions.map { it.keys.keyVersion })
        assertNull(keys.versions.single().recoverySignature)
    }

    @Test
    fun `refuses a second registration and a taken signing key`() {
        val alice = cloak.user()
        assertCloakError(CloakErrorCode.ALREADY_EXISTS) { cloak.server.identity.register(alice.hostUserId, alice.registration()) }

        val other = TestClient()
        val stolen = alice.registration().copy(signature = alice.sign(Messages.keyStatement(alice.keys.copy(userId = other.id), null)))
        assertCloakError(CloakErrorCode.ALREADY_EXISTS) { cloak.server.identity.register(other.hostUserId, stolen) }
    }

    @Test
    fun `racing registrations of one signing key by several users store it once and refuse the rest cleanly`() {
        val owner = TestClient()
        val users = List(8) { TestClient() }
        val commands = users.associateWith { user ->
            owner.registration().copy(signature = owner.sign(Messages.keyStatement(owner.keys.copy(userId = user.id), null)))
        }

        val outcomes = race(commands.map { (user, command) -> { cloak.server.identity.register(user.hostUserId, command) } })

        assertEquals(1, outcomes.count { it == null }, "$outcomes")
        assertEquals(users.size - 1, outcomes.count { it == CloakErrorCode.ALREADY_EXISTS }, "$outcomes")
        assertEquals(1L, cloak.number("select count(*) from cloak.identities"))
    }

    @Test
    fun `refuses a statement the signing key did not sign, unusable keys and weak KDF parameters`() {
        val bob = TestClient()
        val registration = bob.registration()

        assertCloakError(CloakErrorCode.BAD_SIGNATURE) {
            cloak.server.identity.register(bob.hostUserId, registration.copy(signature = TestBlobs.blob(65)))
        }
        val identityPoint = ByteString(byteArrayOf(1) + ByteArray(31))
        // The identity point with the sign bit set: not canonical, though not in the small-order list.
        val signedIdentity = ByteString(byteArrayOf(1) + ByteArray(30) + byteArrayOf(0x80.toByte()))
        val unusable = mapOf(
            "/signingPublicKey" to registration.copy(signingPublicKey = identityPoint),
            "/recoverySigningPublicKey" to registration.copy(recoverySigningPublicKey = signedIdentity),
            // An X25519 key of small order, which no vault key could be sealed to.
            "/encryptionPublicKey" to registration.copy(encryptionPublicKey = ByteString(ByteArray(32))),
        )
        unusable.forEach { (pointer, command) ->
            val error = assertCloakError(CloakErrorCode.VALIDATION_FAILED) { cloak.server.identity.register(bob.hostUserId, command) }
            assertEquals(pointer to "public_key", error.fieldErrors.single().let { it.pointer to it.code })
        }
        assertCloakError(CloakErrorCode.VALIDATION_FAILED) {
            cloak.server.identity.register(bob.hostUserId, registration.copy(kdf = registration.kdf.copy(iterations = 11)))
        }
    }

    @Test
    fun `password parameters are bounded as the vectors say`() {
        val limits = TestVectors.file("kdf.json").obj("kdfLimits")
        fun registering(json: JsonObject): () -> Unit {
            val user = TestClient()
            val command = user.registration()
            val kdf = KdfParams(json.bytes("salt"), json.int("memoryKib"), json.int("iterations"), json.int("parallelism"))
            return { cloak.server.identity.register(user.hostUserId, command.copy(kdf = kdf)) }
        }

        limits.array("accept").forEach { registering(it)() }
        limits.array("refuse").forEach { assertCloakError(CloakErrorCode.VALIDATION_FAILED, registering(it)) }
    }

    @Test
    fun `a bundle has exactly the size its key version gives it`() {
        val bob = TestClient()
        val registration = bob.registration()
        for (size in listOf(BlobRules.FIRST_BUNDLE_BYTES - 1, BlobRules.FIRST_BUNDLE_BYTES + 32)) {
            assertCloakError(CloakErrorCode.VALIDATION_FAILED) {
                cloak.server.identity.register(bob.hostUserId, registration.copy(privateKeyBundle = TestBlobs.blob(size)))
            }
            assertCloakError(CloakErrorCode.VALIDATION_FAILED) {
                cloak.server.identity.register(bob.hostUserId, registration.copy(recoveryKeyBundle = TestBlobs.blob(size)))
            }
        }
        val alice = cloak.user()
        assertCloakError(CloakErrorCode.VALIDATION_FAILED) {
            val bundle = TestBlobs.blob(BlobRules.FIRST_BUNDLE_BYTES + 32)
            cloak.server.identity.updateCredentials(alice.id, cloak.credentialsChange(alice, expected = 1, bundle = bundle))
        }
    }

    @Test
    fun `refuses a credentials change signed for another key version before its signature`() {
        val alice = cloak.user()
        val command = cloak.credentialsChange(alice, expected = 1).copy(
            keyVersion = 2,
            privateKeyBundle = TestBlobs.blob(BlobRules.FIRST_BUNDLE_BYTES + 32),
        )

        val conflict = assertCloakError(CloakErrorCode.IDENTITY_VERSION_CONFLICT) {
            cloak.server.identity.updateCredentials(alice.id, command)
        }

        assertEquals(1, conflict.currentVersion)
        for (version in listOf(0, 101)) {
            assertCloakError(CloakErrorCode.VALIDATION_FAILED) {
                cloak.server.identity.updateCredentials(alice.id, command.copy(keyVersion = version))
            }
        }
    }

    @Test
    fun `racing credentials changes store one and answer the others with the version that won`() {
        val alice = cloak.user()
        val commands = List(6) { cloak.credentialsChange(alice, expected = 1) }

        val outcomes = race(commands.map { command -> { cloak.server.identity.updateCredentials(alice.id, command) } })

        assertEquals(1, outcomes.count { it == null }, "$outcomes")
        assertEquals(5, outcomes.count { it == CloakErrorCode.CREDENTIALS_VERSION_CONFLICT }, "$outcomes")
    }

    @Test
    fun `a deleted identity answers identity_deleted to everything and never registers again`() {
        val alice = cloak.user()
        val bob = cloak.user()
        transaction(Database.connect(cloak.dataSource)) { IdentityRepository.tombstone(alice.id, cloak.clock.now()) }

        assertCloakError(CloakErrorCode.IDENTITY_DELETED) { cloak.server.identity.get(alice.id) }
        assertCloakError(CloakErrorCode.IDENTITY_DELETED) { cloak.server.identity.requireNotDeleted(alice.id) }
        assertCloakError(CloakErrorCode.IDENTITY_DELETED) {
            cloak.server.identity.updateCredentials(alice.id, cloak.credentialsChange(alice, expected = 1))
        }
        assertCloakError(CloakErrorCode.IDENTITY_DELETED) {
            cloak.server.identity.register(alice.hostUserId, TestClient(alice.hostUserId).registration())
        }
        val keys = cloak.server.identity.userKeys(bob.id, listOf(alice.id)).items.single()
        assertEquals(true, keys.deleted)
        assertNull(keys.hostUserId)
        assertEquals(listOf(alice.keys), keys.versions.map { it.keys })
    }

    @Test
    fun `changes credentials once per version, signed by the current keys for the next version`() {
        val alice = cloak.user()
        val command = cloak.credentialsChange(alice, expected = 1)

        assertEquals(2, cloak.server.identity.updateCredentials(alice.id, command).credentialsVersion)
        val conflict = assertCloakError(CloakErrorCode.CREDENTIALS_VERSION_CONFLICT) {
            cloak.server.identity.updateCredentials(alice.id, command)
        }
        assertEquals(2, conflict.currentVersion)
    }

    @Test
    fun `refuses a credentials change whose statement does not match what it carries`() {
        val alice = cloak.user()
        val command = cloak.credentialsChange(alice, expected = 1)
        val forLater = cloak.credentialsChange(alice, expected = 2)

        assertCloakError(CloakErrorCode.BAD_SIGNATURE) {
            cloak.server.identity.updateCredentials(alice.id, command.copy(kdf = KdfParams(TestBlobs.random(16), 131_072, 4)))
        }
        assertCloakError(CloakErrorCode.BAD_SIGNATURE) {
            cloak.server.identity.updateCredentials(alice.id, command.copy(signature = forLater.signature))
        }
        assertCloakError(CloakErrorCode.BAD_SIGNATURE) {
            cloak.server.identity.updateCredentials(alice.id, command.copy(signature = TestClient().sign(ByteString(1, 2, 3))))
        }
        assertEquals(1, cloak.server.identity.get(alice.id).credentialsVersion)
    }

    @Test
    fun `derives the user id from the host user id and keeps both`() {
        val host = HostUserId.of("auth0|64b7f1c2e4")
        val client = TestClient(host)
        val identity = cloak.server.identity.register(host, client.registration())

        assertEquals(UserId(Uuid.parse("cd85e682-c849-5f1b-812f-01bf96b0f91e")), identity.keys.userId)
        assertEquals(host, cloak.server.identity.get(client.id).hostUserId)
        // The same host id cannot register twice.
        assertCloakError(CloakErrorCode.ALREADY_EXISTS) { cloak.server.identity.register(host, TestClient(host).registration()) }
    }

    @Test
    fun `reads several users' keys and names the missing ones`() {
        val alice = cloak.user()
        val nobody = UserId(Uuid.random())

        val batch = cloak.server.identity.userKeys(alice.id, listOf(alice.id, nobody))

        assertEquals(listOf(alice.id), batch.items.map { it.userId })
        assertEquals(listOf(alice.hostUserId), batch.items.map { it.hostUserId })
        assertEquals(listOf(nobody), batch.missingUserIds)
    }
}
