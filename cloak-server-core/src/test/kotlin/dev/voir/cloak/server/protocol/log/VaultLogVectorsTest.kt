package dev.voir.cloak.server.protocol.log

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.protocol.Merkle
import dev.voir.cloak.server.protocol.Messages
import dev.voir.cloak.server.protocol.TestVectors
import dev.voir.cloak.server.protocol.array
import dev.voir.cloak.server.protocol.bytes
import dev.voir.cloak.server.protocol.hex
import dev.voir.cloak.server.protocol.int
import dev.voir.cloak.server.protocol.long
import dev.voir.cloak.server.protocol.obj
import dev.voir.cloak.server.protocol.optionalString
import dev.voir.cloak.server.protocol.string
import dev.voir.cloak.server.protocol.unhex
import dev.voir.cloak.server.protocol.userId
import dev.voir.cloak.server.protocol.uuid
import dev.voir.cloak.server.protocol.vaultId
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.uuid.Uuid

/**
 * Checks the log rules against every log of the shared vectors, once in a single reading and once
 * as the server appends: each entry on a state stored after the one before.
 */
class VaultLogVectorsTest {
    /** The log vectors. */
    private val vectors = TestVectors.file("vault-log.json")

    /** The logs that hold, by name. */
    private val logs: Map<String, JsonObject> = vectors.array("logs").associateBy { it.string("name") }

    @Test
    fun `kinds, vault kinds and roles have the protocol's codes`() {
        val codes = vectors.obj("enumerations")
        fun expected(name: String) = codes.obj(name).mapValues { it.value.jsonPrimitive.int }

        assertEquals(expected("kind"), LogEntryKind.entries.associate { it.code to it.protocolCode })
        assertEquals(expected("vaultKind"), VaultKind.entries.associate { it.code to it.protocolCode })
        assertEquals(expected("role"), Role.entries.associate { it.code to it.protocolCode })
    }

    @TestFactory
    fun `every log that holds gives its state`(): List<DynamicTest> =
        logs.values.flatMap { log ->
            listOf(false, true).map { stored ->
                DynamicTest.dynamicTest("${log.string("name")}${if (stored) ", stored between entries" else ""}") {
                    log.array("entries").forEach { json ->
                        val message = Messages.logEntry(checkNotNull(entryOf(json)).fields)
                        assertEquals(json.string("message"), message.hex())
                    }
                    val reading = Reading(log.vaultId("vaultId"), stored)
                    val states = log.array("states").associateBy { it.long("seq") }
                    log.array("entries").forEach { entry ->
                        assertNull(reading.read(listOf(entry)))
                        val expected = states.getValue(entry.obj("entry").long("seq"))
                        assertEquals(expectedState(expected), reading.describe())
                    }
                }
            }
        }

    @TestFactory
    fun `every negative log is refused at its entry for its reason`(): List<DynamicTest> =
        vectors.array("negatives").flatMap { negative ->
            listOf(false, true).map { stored ->
                DynamicTest.dynamicTest("${negative.string("name")}${if (stored) ", stored between entries" else ""}") {
                    val log = logs.getValue(negative.string("log"))
                    val entries = log.array("entries").take(negative.int("after")) + negative.array("entries")
                    val refusal = Reading(log.vaultId("vaultId"), stored).read(entries)
                    assertEquals(negative.string("reason") to negative.long("failSeq"), refusal)
                }
            }
        }

    /** One reading of a log; with [stored], every entry starts on what the one before stored. */
    private class Reading(private val vaultId: VaultId, private val stored: Boolean) {
        private var state = LogState(vaultId)
        private var reader = VaultLogReader(state, TestVectors.keys)

        /** Reads entries; returns the first refusal and its `seq`, or `null`. */
        fun read(entries: List<JsonObject>): Pair<String, Long>? {
            try {
                for (json in entries) {
                    val entry = entryOf(json) ?: return LogRefusal.MALFORMED.code to state.seq + 1
                    val leaves = try {
                        json["checkpointLeaves"]?.let { json.array("checkpointLeaves").map(TestVectors::leafOf).onEach(Merkle::leafData) }
                    } catch (_: IllegalArgumentException) {
                        return LogRefusal.MALFORMED.code to entry.fields.seq
                    }
                    // The hash and the leaves are what a member is served; a request names neither.
                    if (reader.append(entry) != json.bytes("entryHash")) return LogRefusal.BROKEN_CHAIN.code to entry.fields.seq
                    if (leaves != null && !match(leaves, entry)) return "bad_checkpoint" to entry.fields.seq
                    if (stored) store()
                }
            } catch (violation: LogViolation) {
                return violation.reason to violation.seq
            }
            return null
        }

        /** Keeps the changes and starts over from them, as the next request does. */
        private fun store() {
            val before = state
            state = LogState(
                vaultId, state.vaultKind, state.seq, state.headHash, state.keyVersion, state.members, state.deleted, before::newestCommittedVersion,
            )
            reader = VaultLogReader(state, TestVectors.keys)
        }

        /** The state in the words of the vectors. */
        fun describe(): Map<String, Any?> = mapOf(
            "vaultKind" to state.vaultKind?.code,
            "deleted" to state.deleted,
            "keyVersion" to state.keyVersion,
            "members" to state.members.map { (id, it) -> listOf(id, it.role.code, it.userKeyVersion) }.toSet(),
        )

        /** Whether the leaves name each section once and give the signed root (§7.5). */
        private fun match(leaves: List<CheckpointLeaf>, entry: SignedLogEntry): Boolean =
            leaves.distinctBy { it.nodeId to it.sectionName }.size == leaves.size &&
                Merkle.root(leaves.sortedWith(Merkle.sectionOrder)) == entry.fields.checkpoint
    }

    /** Reading vectors. */
    private companion object {
        /** The state a vector expects, in the shape of [Reading.describe]. */
        fun expectedState(state: JsonObject): Map<String, Any?> = mapOf(
            "vaultKind" to state.string("vaultKind"),
            "deleted" to state.string("deleted").toBooleanStrict(),
            "keyVersion" to state.int("keyVersion"),
            "members" to state.array("members").map {
                listOf(it.userId("userId"), it.string("role"), it.int("keyVersion"))
            }.toSet(),
        )

        /**
         * A vector entry, or `null` when a field is outside the range of its type, which the API's
         * types already refuse (`validation_failed`).
         */
        fun entryOf(json: JsonObject): SignedLogEntry? {
            val entry = json.obj("entry")
            val fields = try {
                LogFields(
                    vaultId = entry.vaultId("vaultId"),
                    seq = entry.long("seq"),
                    previousHash = json.optionalString("previousHash")?.unhex()?.takeIf { hash -> (0 until hash.size).any { hash[it] != 0.toByte() } },
                    kind = LogEntryKind.fromCode(entry.string("kind")),
                    vaultKind = entry.optionalString("vaultKind")?.let(VaultKind::fromCode),
                    subjectUserId = entry.optionalString("subjectUserId")?.let { UserId(Uuid.parse(it)) },
                    role = entry.optionalString("role")?.let(Role::fromCode),
                    keyVersion = entry.int("keyVersion"),
                    subjectKeys = entry.optionalString("subjectKeys")?.unhex(),
                    subjectKeyVersion = entry["subjectKeyVersion"]?.jsonPrimitive?.int,
                    keyCommitment = entry.optionalString("keyCommitment")?.unhex(),
                    checkpoint = entry.optionalString("checkpoint")?.unhex(),
                    authorUserId = entry.userId("authorUserId"),
                    authorKeyVersion = entry.int("authorKeyVersion"),
                )
            } catch (_: IllegalArgumentException) {
                return null
            }
            return SignedLogEntry(fields, json.bytes("signature"), json.optionalString("confirmation")?.unhex())
        }
    }
}
