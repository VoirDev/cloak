package dev.voir.cloak.server.protocol

import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.section.domain.SeenSection
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.uuid.Uuid

/**
 * Checks the server's encoding, signed messages, strict signatures and checkpoints against the
 * shared test vectors, so the server refuses exactly what members refuse.
 */
class ProtocolVectorsTest {
    /** The identity vectors. */
    private val identity = TestVectors.file("identity.json")

    /** The checkpoint vectors. */
    private val checkpoints = TestVectors.file("checkpoints.json")

    @TestFactory
    fun `canonical encoding matches every vector`(): List<DynamicTest> =
        TestVectors.file("encoding.json").array("cases").map { case ->
            DynamicTest.dynamicTest(case.string("name")) { assertEquals(case.string("expected"), encode(case.array("fields")).hex()) }
        }

    @Test
    fun `canonical strings are well-formed Unicode`() {
        for (value in TestVectors.file("encoding.json").strings("notWellFormed")) {
            assertFailsWith<IllegalArgumentException> { Canonical().str(value) }
        }
        assertEquals("000478efbfbd", Canonical().str("x\uFFFD").build().hex())
        assertEquals("0004f09f9880", Canonical().str("\uD83D\uDE00").build().hex())
    }

    @TestFactory
    fun `strict Ed25519 gives every vector verdict`(): List<DynamicTest> =
        TestVectors.file("signatures.json").array("cases").map { case ->
            DynamicTest.dynamicTest(case.string("name")) {
                val refusal = StrictEd25519.check(case.bytes("publicKey"), case.bytes("message"), case.bytes("signature"))
                assertEquals(case.optionalString("reason"), refusal?.code)
            }
        }

    @Test
    fun `no point of small order is a signing key`() {
        for (point in TestVectors.file("signatures.json").strings("smallOrderPoints")) assertNotNull(StrictEd25519.refusal(point.unhex()), point)
    }

    @TestFactory
    fun `X25519 public keys get every vector verdict`(): List<DynamicTest> =
        identity.array("encryptionKeys").map { case ->
            DynamicTest.dynamicTest(case.string("key")) {
                assertEquals(case.optionalString("reason"), X25519Keys.refusal(case.bytes("key"))?.code)
            }
        }

    @Test
    fun `fingerprints and key statements match and verify`() {
        identity.array("identities").forEach { json ->
            assertEquals(json.string("keysDigest"), Messages.keysDigest(TestVectors.keysOf(json)).hex())
        }
        identity.array("statements").forEach { json ->
            val userId = json.userId("userId")
            val version = json.int("keyVersion")
            val keys = keysOf(userId, version)
            val message = Messages.keyStatement(keys, json.optionalString("previousKeysDigest")?.unhex())
            assertEquals(json.string("message"), message.hex())
            assertNull(StrictEd25519.check(keys.signingPublicKey, message, json.bytes("signature")))
            json.optionalString("recoverySignature")?.let { recovery ->
                assertNull(StrictEd25519.check(keysOf(userId, version - 1).recoverySigningPublicKey, message, recovery.unhex()))
            }
        }
    }

    @TestFactory
    fun `key statements that must not verify do not`(): List<DynamicTest> =
        identity.array("statementNegatives").map { case ->
            DynamicTest.dynamicTest(case.string("name")) {
                assertEquals("bad_statement", case.string("reason"))
                val names = identity.array("identities").associateBy { it.string("name") }
                val changed = case["changedKeys"] as? JsonObject ?: JsonObject(emptyMap())
                val keys = TestVectors.keysOf(JsonObject(names.getValue(case.string("identity")) + changed))
                val previous = case.optionalString("previous")?.let { TestVectors.keysOf(names.getValue(it)) }
                val statement = case.obj("statement")
                val message = Messages.keyStatement(keys, previous?.let(Messages::keysDigest))
                val signed = StrictEd25519.check(keys.signingPublicKey, message, statement.bytes("signature")) == null
                val recovery = statement.optionalString("recoverySignature")?.unhex()
                val recovered = when {
                    previous == null -> recovery == null
                    recovery == null -> false
                    else -> StrictEd25519.check(previous.recoverySigningPublicKey, message, recovery) == null
                }
                val follows = keys.keyVersion == (previous?.keyVersion ?: 0) + 1 && keys.userId == (previous?.userId ?: keys.userId)
                val signingKeys = listOf(keys.signingPublicKey, keys.recoverySigningPublicKey)
                val usable = X25519Keys.refusal(keys.encryptionPublicKey) == null && signingKeys.all { StrictEd25519.refusal(it) == null }
                assertFalse(signed && recovered && follows && usable)
            }
        }

    @Test
    fun `user ids derive from host user ids as UUIDv5`() {
        assertEquals(identity.string("userNamespace"), UserId.NAMESPACE.toString())
        identity.array("userIds").forEach { assertEquals(it.userId("userId"), HostUserId.of(it.string("hostUserId")).userId) }
    }

    @Test
    fun `what a user signs for a request matches and verifies`() {
        val requests = identity.obj("requests")
        val userId = requests.obj("signer").userId("userId")
        val version = requests.obj("signer").int("keyVersion")
        val keys = keysOf(userId, version)

        fun check(json: JsonObject, message: ByteString) {
            assertEquals(json.string("message"), message.hex())
            val signatures = listOf("signature" to keys.signingPublicKey, "recoverySignature" to keys.recoverySigningPublicKey)
                .filter { (name, _) -> name in json }
            assertTrue(signatures.isNotEmpty())
            for ((name, key) in signatures) assertNull(StrictEd25519.check(key, message, json.bytes(name)), name)
        }

        val credentials = requests.obj("credentials")
        val kdf = credentials.obj("kdf")
        check(
            credentials,
            Messages.credentials(
                userId,
                version,
                credentials.int("credentialsVersion"),
                credentials.bytes("privateKeyBundle"),
                KdfParams(kdf.bytes("salt"), kdf.int("memoryKib"), kdf.int("iterations"), kdf.int("parallelism")),
            ),
        )
        val deletion = requests.obj("identityDeletion")
        check(deletion, Messages.identityDeletion(userId, version, deletion.int("credentialsVersion"), deletion.long("notAfter")))
        val acceptance = requests.obj("vaultAcceptance")
        check(
            acceptance,
            Messages.vaultAcceptance(userId, version, acceptance.vaultId("vaultId"), acceptance.long("logSeq"), acceptance.bytes("logHeadHash")),
        )
        val replacement = requests.obj("keyReplacement")
        check(
            replacement,
            Messages.keyReplacement(userId, version, replacement.bytes("keysDigest"), replacement.long("notAfter")),
        )
    }

    @Test
    fun `host user ids are 1 to 255 bytes of well-formed Unicode without U+0000`() {
        for (value in identity.strings("refusedHostUserIds")) {
            assertFailsWith<IllegalArgumentException> { HostUserId.of(value) }
        }
        assertEquals(255, HostUserId.of("x".repeat(255)).value.length)
    }

    @TestFactory
    fun `checkpoint trees match every vector`(): List<DynamicTest> =
        checkpoints.array("trees").map { tree ->
            DynamicTest.dynamicTest("tree of ${tree.int("size")}") {
                val leaves = tree.array("leaves").map(TestVectors::leafOf)
                assertEquals(tree.string("root"), Merkle.root(leaves).hex())
                tree.array("leaves").forEachIndexed { index, json ->
                    assertEquals(json.string("leafData"), Merkle.leafData(leaves[index]).hex())
                    assertEquals(json.string("leafHash"), Merkle.leafHash(leaves[index]).hex())
                }
            }
        }

    @Test
    fun `leaves are ordered as the vector orders them`() {
        val order = checkpoints.obj("order")
        val sorted = order.array("given").map(TestVectors::leafOf).sortedWith(Merkle.sectionOrder)

        assertEquals(order.array("ordered").map(TestVectors::leafOf), sorted)
        assertEquals(order.string("root"), Merkle.root(sorted).hex())
        assertEquals(checkpoints.string("emptyRoot"), Merkle.root(emptyList()).hex())
    }

    @TestFactory
    fun `node deletions match every vector`(): List<DynamicTest> =
        TestVectors.file("sections.json").array("deletions").map { deletion ->
            DynamicTest.dynamicTest(deletion.string("name")) {
                val header = deletion.obj("header")
                val sections = deletion.array("sections").map(TestVectors::leafOf).map { SeenSection(it.sectionName, it.dataVersion, it.writeHash) }
                assertEquals(header.string("sectionsDigest"), Messages.sectionsDigest(sections).hex())
                val fields = NodeDeletionFields(
                    header.long("logSeq"),
                    header.bytes("logHeadHash"),
                    header.bytes("sectionsDigest"),
                    header.userId("writerUserId"),
                    header.int("writerKeyVersion"),
                )
                val message = Messages.nodeDeletion(NodeAddress(header.vaultId("vaultId"), NodeId(header.uuid("nodeId"))), fields)
                assertEquals(deletion.string("message"), message.hex())
            }
        }

    @TestFactory
    fun `section write messages and hashes match every vector`(): List<DynamicTest> {
        val sections = TestVectors.file("sections.json")
        val malformed = sections.array("cases").filter { it.optionalString("reason") == "malformed" }.map { it.string("write") }.toSet()
        return sections.array("writes").map { write ->
            DynamicTest.dynamicTest(write.string("name")) {
                if (write.string("name") in malformed) {
                    // The server's types cannot hold such a name, so no write with it exists.
                    assertFailsWith<IllegalArgumentException> { writeFieldsOf(write.obj("header")) }
                    return@dynamicTest
                }
                val message = Messages.sectionWrite(writeFieldsOf(write.obj("header")))
                assertEquals(write.string("message"), message.hex())
                assertEquals(write.string("writeHash"), sha256(message).hex())
                write.optionalString("ciphertext")?.let { assertEquals(write.obj("header").string("ciphertextHash"), sha256(it.unhex()).hex()) }
            }
        }
    }

    /** Fields of a vector write. */
    private fun writeFieldsOf(header: JsonObject): SectionWriteFields =
        SectionWriteFields(
            vaultId = header.vaultId("vaultId"),
            nodeId = NodeId(header.uuid("nodeId")),
            sectionName = SectionName(header.string("sectionName")),
            vaultKeyVersion = header.int("vaultKeyVersion"),
            dataVersion = header.long("dataVersion"),
            deleted = header.int("deleted") == 1,
            logSeq = header.long("logSeq"),
            logHeadHash = header.bytes("logHeadHash"),
            previousWriteHash = header.optionalString("previousWriteHash")?.unhex(),
            writerUserId = header.userId("writerUserId"),
            writerKeyVersion = header.int("writerKeyVersion"),
            ciphertextHash = header.optionalString("ciphertextHash")?.unhex(),
        )

    /** A key version of the vectors. */
    private fun keysOf(userId: UserId, keyVersion: Int) = checkNotNull(TestVectors.keys.keys(userId, keyVersion))

    /** Encodes typed vector fields. */
    private fun encode(fields: List<JsonObject>): ByteString =
        fields.fold(Canonical()) { builder, field ->
            val value = field.getValue("value").jsonPrimitive
            when (field.string("type")) {
                "label", "str" -> builder.str(value.content)
                "u8" -> builder.u8(value.int)
                "u32" -> builder.u32(value.long.toInt())
                "u64" -> builder.u64(value.content.toULong())
                "flag" -> builder.flag(value.int == 1)
                "uuid" -> builder.uuid(Uuid.parse(value.content))
                "key32" -> builder.key32(value.content.unhex())
                "digest32" -> builder.digest32(value.content.unhex())
                else -> error("Unknown field type")
            }
        }.build()
}
