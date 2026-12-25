package dev.voir.cloak.spring

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.node.domain.PurgeResult
import dev.voir.cloak.server.testing.TestAction
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.testing.TestProtocol
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import dev.voir.cloak.spring.CloakApi.Companion.b64
import dev.voir.cloak.spring.CloakApi.Companion.bytes
import dev.voir.cloak.spring.CloakApi.Companion.inAMinute
import dev.voir.cloak.spring.CloakApi.Companion.json
import dev.voir.cloak.spring.testhost.CloakTestApplication
import dev.voir.cloak.spring.testhost.RecordingOtherSessions
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.http.HttpMethod.GET
import org.springframework.http.HttpMethod.POST
import org.springframework.http.HttpMethod.PUT
import org.springframework.test.web.servlet.MockMvc
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.time.Instant
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.uuid.Uuid

/** Every operation over HTTP, every response checked against the OpenAPI contract. */
@SpringBootTest(classes = [CloakTestApplication::class])
@AutoConfigureMockMvc
class CloakApiTest {
    @Autowired
    private lateinit var mvc: MockMvc

    @Autowired
    private lateinit var mapper: JsonMapper

    @Autowired
    private lateinit var server: CloakServer

    @Autowired
    private lateinit var sessions: RecordingOtherSessions

    private lateinit var api: CloakApi

    private lateinit var alice: TestClient

    private lateinit var bob: TestClient

    @BeforeTest
    fun setUp() {
        api = CloakApi(mvc, mapper, server)
        alice = api.registered()
        bob = api.registered()
    }

    /** A vault as [user] is told about it, or `null` when it is not found. */
    private fun vaultOf(user: TestClient, vault: VaultId): JsonNode? =
        api.call(POST, "/vaults/batch-get", user, mapOf("items" to listOf(json("vaultId" to vault))))["items"].single()["vault"]

    /** Replaces the keys of [user], whose later requests are signed with the new ones. */
    private fun replaceKeys(user: TestClient): CloakApi.Response =
        api.call(POST, "/identity/keys", user, CloakApi.replacement(user.replaceKeys(inAMinute())))

    @Test
    fun `the contract and the server name the same error codes`() {
        assertEquals(OpenApiContract.errorCodes.toSet(), CloakErrorCode.entries.map { it.code }.toSet())
    }

    @Test
    fun `meta needs no session, other endpoints do, and its limits are the contract's`() {
        val meta = api.call(GET, "/meta")
        val problem = api.call(GET, "/identity")

        val limits = OpenApiContract.examples("Limits")
        assertEquals(limits, limits.keys.associateWith { meta["limits"][it].asLong() })
        assertTrue(Instant.parse(meta["now"].asString()).isAfter(Instant.now().minusSeconds(60)))
        assertEquals("unauthenticated", problem.code)
    }

    @Test
    fun `an identity is registered once and read back`() {
        val carol = TestClient()

        assertEquals("identity_required", api.call(GET, "/identity", carol).code)
        assertEquals("identity_required", api.act(carol, VaultId(Uuid.random())) { create() }.code)
        assertEquals(201, api.call(POST, "/identity", carol, CloakApi.registration(carol.registration())).status)
        assertEquals("already_exists", api.call(POST, "/identity", carol, CloakApi.registration(carol.registration())).code)
        val identity = api.call(GET, "/identity", carol)

        assertEquals(b64(carol.keys.recoverySigningPublicKey), identity["keys"]["recoverySigningPublicKey"].asString())
        // The host's id travels with the identity and the keys; the user id derives from it.
        assertEquals(carol.hostUserId.value, identity["hostUserId"].asString())
        assertEquals(carol.id.value.toString(), identity["keys"]["userId"].asString())
    }

    @Test
    fun `keys are replaced first, and each vault follows on its own`() {
        val vault = api.vault(alice)
        val old = alice.device()

        val replaced = replaceKeys(alice)
        assertEquals(2, replaced["keys"]["keyVersion"].asInt())
        assertEquals(1, sessions.asked.count { it == alice.hostUserId.value })

        val stale = api.act(old, VaultId(Uuid.random())) { create() }
        assertEquals("identity_version_conflict" to 2, stale.code to stale["currentVersion"].asInt())
        val waiting = api.call(GET, "/vaults", alice)["items"].single()
        assertFalse(waiting["accepted"].asBoolean())
        assertEquals(1, waiting["acceptance"]["keyVersion"].asInt())
        assertEquals(emptyList(), waiting["unacceptedUserIds"].strings())
        val refused = api.act(alice, vault) { createNode() }
        assertEquals("not_accepted" to vault.value.toString(), refused.code to refused["vaultId"].asString())

        api.applied(alice, vault) {
            record()
            accept()
        }
        assertTrue(checkNotNull(vaultOf(alice, vault))["accepted"].asBoolean())
        val entry = api.call(GET, "/vaults/${vault.value}/log?afterSeq=1", alice)["items"].single()
        assertEquals("member_keys_replaced" to 2, entry["kind"].asString() to entry["subjectKeyVersion"].asInt())
    }

    @Test
    fun `people read each other's key versions`() {
        replaceKeys(alice)
        val missing = Uuid.random().toString()

        val batch = api.call(POST, "/users/keys/batch-get", bob, mapOf("userIds" to listOf(alice.id.value.toString(), missing)))

        val keys = batch["items"].single()
        assertEquals(alice.hostUserId.value, keys["hostUserId"].asString())
        assertEquals(listOf(1, 2), keys["versions"].toList().map { it["keys"]["keyVersion"].asInt() })
        assertEquals(listOf(false, true), keys["versions"].toList().map { it.has("recoverySignature") })
        assertEquals(listOf(missing), batch["missingUserIds"].strings())
    }

    @Test
    fun `credentials change by a signed statement`() {
        val change = TestProtocol.credentialsChange(alice, 1, KdfParams(TestBlobs.random(16), 131_072, 4), TestBlobs.blob(138))

        val forged = api.call(PUT, "/identity/credentials", alice, CloakApi.credentials(change) + ("signature" to b64(TestBlobs.blob(65))))
        assertEquals("bad_signature", forged.code)
        assertEquals(2, api.call(PUT, "/identity/credentials", alice, CloakApi.credentials(change))["credentialsVersion"].asInt())
        val again = api.call(PUT, "/identity/credentials", alice, CloakApi.credentials(change))
        assertEquals("credentials_version_conflict" to 2, again.code to again["currentVersion"].asInt())
    }

    @Test
    fun `an identity is deleted once it is in no vault`() {
        val vault = api.vault(alice)
        api.join(alice, vault, bob, Role.VIEWER)
        fun deletion() = api.call(POST, "/identity/deletion", alice, CloakApi.deletion(alice.deleteIdentity(inAMinute())))

        val refused = deletion()
        assertEquals("identity_in_vaults", refused.code)
        assertEquals(listOf(vault.value.toString()), refused["vaultIds"].strings())
        api.applied(alice, vault) { delete() }
        val deleted = deletion()

        assertEquals(204 to null, deleted.status to deleted.body)
        assertEquals("identity_deleted", api.call(GET, "/identity", alice).code)
        val keys = api.call(POST, "/users/keys/batch-get", bob, mapOf("userIds" to listOf(alice.id.value.toString())))["items"].single()
        assertTrue(keys["deleted"].asBoolean())
        assertFalse(keys.has("hostUserId"))
        assertTrue(checkNotNull(vaultOf(bob, vault))["deleted"].asBoolean())
    }

    @Test
    fun `an invited person sees the invitation, and is a member once they accept`() {
        val vault = api.vault(alice)
        assertEquals(null, vaultOf(bob, vault))

        api.applied(alice, vault) { add(bob.keys, Role.VIEWER) }
        val invitation = api.call(GET, "/vaults?pending=true", bob)["items"].single()
        assertFalse(invitation["accepted"].asBoolean() || invitation.has("acceptance"))
        assertEquals("shared", invitation["kind"].asString())
        assertEquals(alice.id.value.toString(), invitation["addedByUserId"].asString())
        assertEquals(0, api.call(GET, "/vaults", bob)["items"].size())
        val refused = api.act(bob, vault) { createNode() }
        assertEquals("not_accepted" to vault.value.toString(), refused.code to refused["vaultId"].asString())

        api.applied(bob, vault) { accept() }
        val own = api.call(GET, "/vaults", bob)["items"].single()
        assertEquals(2, own["acceptance"]["logSeq"].asInt())
        assertTrue(own["acceptance"].has("acceptedAt"))
        val needed = api.act(bob, vault) { createNode() }
        assertEquals("role_required" to "editor", needed.code to needed["role"].asString())
    }

    @Test
    fun `an answer says what the vault became, and lists page`() {
        val first = VaultId(Uuid.random())
        val second = api.vault(alice)

        val changed = api.act(alice, first) {
            create(VaultKind.PERSONAL)
            write(createNode(), "login")
        }

        val view = checkNotNull(vaultOf(alice, first))
        assertEquals(first.value.toString() to 1, changed["vaultId"].asString() to changed["logSeq"].asInt())
        assertEquals(view["logHeadHash"].asString() to 2, changed["logHeadHash"].asString() to changed["lastChangeSeq"].asInt())
        val page = api.call(GET, "/vaults?limit=1", alice)
        val rest = api.call(GET, "/vaults?limit=1&cursor=${page["nextCursor"].asString()}", alice)
        assertFalse(rest.has("nextCursor"))
        val listed = (page["items"].toList() + rest["items"].toList()).map { it["id"].asString() }
        assertEquals(setOf(first, second).map { it.value.toString() }.toSet(), listed.toSet())
    }

    @Test
    fun `members are demoted, leave and are removed, and the log tells it`() {
        val carol = api.registered()
        val vault = api.vault(alice)
        api.join(alice, vault, bob, Role.EDITOR)
        api.join(alice, vault, carol, Role.VIEWER)

        api.applied(alice, vault) { setRole(bob.keys, Role.VIEWER) }
        assertEquals("viewer", checkNotNull(vaultOf(bob, vault))["role"].asString())
        api.applied(carol, vault) { remove(author.keys) }
        assertEquals(null, vaultOf(carol, vault))
        api.applied(alice, vault) { remove(bob.keys) }
        api.applied(alice, vault) { rotate() }

        assertEquals("not_found", api.call(GET, "/vaults/${vault.value}/sections", bob).code)
        val keys = api.call(GET, "/vaults/${vault.value}/keys", alice)["items"]
        assertEquals(listOf(1, 2), keys.toList().map { it["version"].asInt() })
        assertEquals(listOf(0, 1), keys.toList().map { it["previousVersion"].asInt() })
        assertEquals(listOf(1, 1), keys.toList().map { it["envelopes"].single()["userKeyVersion"].asInt() })
        assertEquals(1, api.call(GET, "/vaults/${vault.value}/keys?afterVersion=1", alice)["items"].size())
        val log = api.call(GET, "/vaults/${vault.value}/log", alice)
        val kinds = listOf("vault_created", "member_added", "member_added", "member_role_set", "member_removed", "member_removed", "key_rotated")
        assertEquals(kinds, log["items"].toList().map { it["kind"].asString() })
        assertEquals("shared", log["items"][0]["vaultKind"].asString())
        assertEquals(listOf(5, 6, 7), api.call(GET, "/vaults/${vault.value}/log?afterSeq=4", alice)["items"].toList().map { it["seq"].asInt() })
    }

    @Test
    fun `ownership is transferred with the recovery signature beside the entry`() {
        val vault = api.vault(alice)
        api.join(alice, vault, bob, Role.ADMIN)

        api.applied(alice, vault) { transfer(bob.keys) }

        assertEquals("owner" to "admin", checkNotNull(vaultOf(bob, vault))["role"].asString() to checkNotNull(vaultOf(alice, vault))["role"].asString())
        val entry = api.call(GET, "/vaults/${vault.value}/log?afterSeq=2", alice)["items"].single()
        assertEquals("ownership_transferred", entry["kind"].asString())
        assertTrue(entry.has("confirmationSignature"))
    }

    @Test
    fun `sections are written, read, listed and deleted`() {
        val vault = api.vault(alice)
        val node = api.applied(alice, vault) { createNode() }
        val path = "/vaults/${vault.value}/nodes/${node.value}"
        fun section() = api.call(GET, path, alice)["sections"].single()

        val first = section()
        val stale = api.act(alice, vault) { write(node) { it.copy(dataVersion = 1, previousWriteHash = null) } }
        assertEquals("vault_changed" to 0, stale.code to stale["change"].asInt())
        api.applied(alice, vault) { write(node) }
        val second = section()
        assertEquals(first["writeHash"].asString(), second["previousWriteHash"].asString())
        assertEquals(TestProtocol.sha256(bytes(second["ciphertext"].asString())), bytes(second["ciphertextHash"].asString()))
        val feed = api.call(GET, "/vaults/${vault.value}/sections?afterChange=1", alice)
        assertEquals(1 to 2, feed["items"].size() to feed["lastChangeSeq"].asInt())

        api.applied(alice, vault) {
            write(node, "login")
            erase(node)
        }
        val headers = api.call(GET, "/vaults/${vault.value}/section-headers", alice)["items"].associateBy { it["sectionName"].asString() }
        val header = headers.getValue("general")
        assertTrue(header["deleted"].asBoolean())
        assertFalse(header.has("ciphertextHash"))
        val sections = api.call(GET, path, alice)["sections"].associateBy { it["sectionName"].asString() }
        assertFalse(sections.getValue("general").has("ciphertext"))
        val asked = listOf("general", "absent").map { json("nodeId" to node, "sectionName" to it) }
        val batch = "/vaults/${vault.value}/section-headers/batch-get"
        val latest = api.call(POST, batch, alice, mapOf("sections" to asked))
        assertEquals(header, latest["items"].single())
        assertEquals("absent", latest["missing"].single()["sectionName"].asString())
        val repeated = api.call(POST, batch, alice, mapOf("sections" to listOf(asked[0], asked[0])))
        assertEquals("/sections/1", repeated["errors"][0]["pointer"].asString())
    }

    @Test
    fun `a deleted node is told with its signature, one the host purged without`() {
        val vault = api.vault(alice)
        val (deleted, purged) = api.applied(alice, vault) { createNode() to createNode() }
        fun node(id: NodeId) = api.call(GET, "/vaults/${vault.value}/nodes/${id.value}", alice)

        api.applied(alice, vault) { deleteNode(deleted) }
        val address = NodeAddress(vault, purged)
        assertEquals(mapOf(address to PurgeResult.PURGED), server.nodes.purge(alice.hostUserId.value, listOf(address)))

        val end = node(deleted)
        assertEquals(0 to alice.id.value.toString(), end["sections"].size() to end["end"]["deletion"]["writerUserId"].asString())
        assertFalse(node(purged)["end"].has("deletion"))
        assertEquals("not_found", node(NodeId(Uuid.random())).code)
        val ended = setOf(deleted, purged).map { it.value.toString() }.toSet()
        for (list in listOf("sections", "section-headers")) {
            val page = api.call(GET, "/vaults/${vault.value}/$list", alice)
            assertEquals(0 to ended, page["items"].size() to page["ended"].toList().map { it["nodeId"].asString() }.toSet())
        }
        val asked = json("nodeId" to purged, "sectionName" to "general")
        val batch = api.call(POST, "/vaults/${vault.value}/section-headers/batch-get", alice, mapOf("sections" to listOf(asked)))
        assertEquals(purged.value.toString(), batch["ended"].single()["nodeId"].asString())
        assertEquals("node_ended", api.act(alice, vault) { write(purged) }.code)
    }

    @Test
    fun `a checkpoint's leaves are listed`() {
        val vault = api.vault(alice)
        val (leaf, node) = api.applied(alice, vault) { createNode().let { write(it) to it } }
        api.applied(alice, vault) { rotate(checkpoint = TestProtocol.checkpoint(listOf(leaf)), throughChangeSeq = 2) }

        val leaves = api.call(GET, "/vaults/${vault.value}/checkpoints/2/leaves", alice)

        assertEquals(2 to 1, leaves["checkpointSeq"].asInt() to leaves["size"].asInt())
        assertFalse(leaves.has("nextCursor"))
        assertEquals(node.value.toString() to b64(leaf.writeHash), leaves["leaves"][0].let { it["nodeId"].asString() to it["writeHash"].asString() })
        assertEquals("not_found", api.call(GET, "/vaults/${vault.value}/checkpoints/1/leaves", alice).code)
    }

    @Test
    fun `a rotation behind the vault's writes is told what it missed`() {
        val vault = api.vault(alice)
        val node = api.applied(alice, vault) { createNode() }

        val refused = api.act(alice, vault) { rotate() }

        assertEquals("vault_changed", refused.code)
        assertEquals(node.value.toString(), refused["changes"]["items"].single()["nodeId"].asString())
        assertEquals(1 to 1, refused["changes"]["throughChangeSeq"].asInt() to refused["changes"]["lastChangeSeq"].asInt())
    }

    @Test
    fun `vaults are read in a batch with what their logs gained`() {
        val vault = api.vault(alice)
        val hidden = api.vault(bob)
        api.applied(alice, vault) { rotate() }

        val read = api.call(
            POST, "/vaults/batch-get", alice,
            mapOf("items" to listOf(json("vaultId" to vault, "afterSeq" to 1), json("vaultId" to hidden))),
        )["items"]

        assertEquals(listOf(true, false), read.toList().map { it["found"].asBoolean() })
        assertEquals("key_rotated", read[0]["log"]["items"].single()["kind"].asString())
        assertFalse(read[1].has("vault") || read[1].has("log"))
    }

    @Test
    fun `reads that carry ciphertext page within one budget, and their cursors cover everything once`() {
        val vault = api.vault(alice)
        val names = (1..9).map { "large_$it" }
        val large = NodeId(Uuid.random())
        api.applied(alice, vault) { createNode(large, names.first()) }
        names.drop(1).chunked(4).forEach { some ->
            api.applied(alice, vault) { some.forEach { write(large, it, TestBlobs.ciphertext(LARGEST_BLOCKS)) } }
        }
        api.applied(alice, vault) { write(large, names.first(), TestBlobs.ciphertext(LARGEST_BLOCKS)) }
        val small = api.applied(alice, vault) { createNode() }
        val budget = api.call(GET, "/meta")["limits"]["maxPageBytes"].asInt()
        val nodes = "/vaults/${vault.value}/nodes"
        fun bytesOf(sections: JsonNode) = sections.sumOf { bytes(it["ciphertext"].asString()).size }

        val first = api.call(GET, "$nodes/${large.value}", alice)
        val cursor = first["nextCursor"].asString()
        val second = api.call(GET, "$nodes/${large.value}?cursor=$cursor", alice)
        assertTrue(bytesOf(first["sections"]) <= budget)
        assertFalse(second.has("nextCursor"))
        assertEquals(names, (first["sections"].toList() + second["sections"].toList()).map { it["sectionName"].asString() })
        assertEquals("validation_failed", api.call(GET, "$nodes/${small.value}?cursor=$cursor", alice).code)

        val feed = generateSequence(api.call(GET, "/vaults/${vault.value}/sections?limit=100", alice)) { page ->
            page.takeIf { it["throughChangeSeq"].asLong() < it["lastChangeSeq"].asLong() }
                ?.let { api.call(GET, "/vaults/${vault.value}/sections?limit=100&afterChange=${it["throughChangeSeq"].asLong()}", alice) }
        }.toList()
        assertTrue(feed.size >= 2)
        feed.forEach { assertTrue(bytesOf(it["items"]) <= budget) }
        val listed = feed.flatMap { page -> page["items"].toList().map { it["sectionName"].asString() } }
        assertEquals((names + "general").sorted(), listed.sorted())
    }

    @Test
    fun `a refused request names its change, vault and reason, and applies nothing`() {
        val vault = api.vault(alice)
        fun assertRefused(code: String, change: Int, response: CloakApi.Response) {
            assertEquals(Triple(code, change, vault.value.toString()), Triple(response.code, response["change"].asInt(), response["vaultId"].asString()))
        }

        val rejected = api.act(alice, vault) {
            createNode()
            remove(author.keys)
        }
        assertRefused("log_rejected", 1, rejected)
        assertEquals("no_owner", rejected["reason"].asString())
        val note = NodeId(Uuid.random())
        api.applied(alice, vault) { createNode(note) }
        val changes = TestAction(server, alice, vault).apply { repeat(2) { write(note) } }.changes.map(CloakApi::change)
        val path = "/vaults/${vault.value}/changes"
        // A value of the wrong form, found by the starter after the body was read.
        val malformed = changes[1] + ("signature" to b64(TestBlobs.blob(64)))
        assertRefused("validation_failed", 1, api.call(POST, path, alice, mapOf("changes" to listOf(changes[0], malformed))))
        // One of the wrong type, found while it is read.
        val mistyped = api.call(POST, path, alice, mapOf("changes" to listOf(changes[0], changes[1] + ("dataVersion" to "1"))))
        assertEquals("validation_failed" to 1, mistyped.code to mistyped["change"].asInt())
        assertEquals("/changes/1/dataVersion", mistyped["errors"][0]["pointer"].asString())

        assertEquals(1, api.call(GET, "/vaults/${vault.value}/sections", alice)["lastChangeSeq"].asInt())
        assertEquals(200, api.call(POST, path, alice, mapOf("changes" to changes)).status)
        assertRefused("vault_changed", 0, api.call(POST, path, alice, mapOf("changes" to changes)))
    }

    private companion object {
        /** Padding blocks of the largest section: 41 + 256 × 4095 bytes, just under 1 MiB. */
        const val LARGEST_BLOCKS = 4_095

        /** The texts of a JSON array. */
        fun JsonNode.strings(): List<String> = toList().map { it.asString() }
    }
}
