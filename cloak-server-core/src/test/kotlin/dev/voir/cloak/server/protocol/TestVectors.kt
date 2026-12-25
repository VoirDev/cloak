package dev.voir.cloak.server.protocol

import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.protocol.log.KeyDirectory
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.domain.VaultId
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import java.io.File
import kotlin.uuid.Uuid

/** The shared test vectors in `cloak-protocol/test-vectors/v1`, which every client must also pass. */
internal object TestVectors {
    /** Directory of the vectors, set by the build. */
    private val DIRECTORY = File(checkNotNull(System.getProperty("cloak.vectors")) { "Set the cloak.vectors system property" })

    /** Reads one vector file. */
    fun file(name: String): JsonObject = Json.parseToJsonElement(File(DIRECTORY, name).readText()).jsonObject

    /** The key versions of `identity.json`, as a server that holds them all. */
    val keys: KeyDirectory = file("identity.json").array("identities").map(::keysOf)
        .associateBy { it.userId to it.keyVersion }
        .let { all -> KeyDirectory { userId, keyVersion -> all[userId to keyVersion] } }

    /** Public keys of a vector identity. */
    fun keysOf(json: JsonObject): PublicKeys =
        PublicKeys(
            userId = json.userId("userId"),
            keyVersion = json.int("keyVersion"),
            cryptoSuite = 1,
            encryptionPublicKey = json.bytes("encryptionPublicKey"),
            signingPublicKey = json.bytes("signingPublicKey"),
            recoverySigningPublicKey = json.bytes("recoverySigningPublicKey"),
        )

    /** A checkpoint leaf of a vector. */
    fun leafOf(json: JsonObject): CheckpointLeaf =
        CheckpointLeaf(NodeId(json.uuid("nodeId")), SectionName(json.string("sectionName")), json.long("dataVersion"), json.bytes("writeHash"))
}

internal fun JsonObject.obj(key: String): JsonObject = getValue(key).jsonObject

internal fun JsonObject.array(key: String): List<JsonObject> = getValue(key).jsonArray.map(JsonElement::jsonObject)

internal fun JsonObject.strings(key: String): List<String> = getValue(key).jsonArray.map { it.jsonPrimitive.content }

internal fun JsonObject.string(key: String): String = getValue(key).jsonPrimitive.content

internal fun JsonObject.optionalString(key: String): String? = this[key]?.takeIf { it != JsonNull }?.jsonPrimitive?.content

internal fun JsonObject.int(key: String): Int = getValue(key).jsonPrimitive.int

internal fun JsonObject.long(key: String): Long = getValue(key).jsonPrimitive.long

internal fun JsonObject.bytes(key: String): ByteString = string(key).unhex()

internal fun JsonObject.uuid(key: String): Uuid = Uuid.parse(string(key))

internal fun JsonObject.userId(key: String): UserId = UserId(uuid(key))

internal fun JsonObject.vaultId(key: String): VaultId = VaultId(uuid(key))

internal fun String.unhex(): ByteString = ByteString(chunked(2).map { it.toInt(16).toByte() }.toByteArray())

internal fun ByteString.hex(): String = toByteArray().joinToString("") { "%02x".format(it) }
