package dev.voir.cloak.spring

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.section.domain.SeenSection
import dev.voir.cloak.server.testing.TestAction
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.testing.TestProtocol
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.spring.CloakApi.Companion.inAMinute
import dev.voir.cloak.spring.testhost.CloakTestApplication
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.http.HttpMethod
import org.springframework.http.HttpMethod.POST
import org.springframework.test.web.servlet.MockMvc
import tools.jackson.databind.json.JsonMapper
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.uuid.Uuid

/** Every keyword of every request schema is enforced over HTTP: a generated type can swallow one. */
@SpringBootTest(classes = [CloakTestApplication::class], properties = ["cloak.max-request-size=128MB"])
@AutoConfigureMockMvc
class ContractStrictnessTest {
    @Autowired
    private lateinit var mvc: MockMvc

    @Autowired
    private lateinit var mapper: JsonMapper

    @Autowired
    private lateinit var server: CloakServer

    private lateinit var api: CloakApi

    private lateinit var alice: TestClient

    private val vault = VaultId(Uuid.random())

    @BeforeTest
    fun setUp() {
        api = CloakApi(mvc, mapper, server)
        alice = api.registered()
        api.applied(alice, vault) { create() }
    }

    @TestFactory
    fun `every broken keyword of a request is refused and named`(): List<DynamicTest> {
        val bodies = requests()
        assertEquals(OpenApiContract.specOperations.filter { it.body != null }.map { it.operationId }.toSet(), bodies.map { it.first }.toSet())
        return bodies.map { (operationId, body) ->
            val name = (body["changes"] as? List<*>)?.joinToString { (it as Map<*, *>)["type"].toString() }.orEmpty()
            DynamicTest.dynamicTest("$operationId $name") { breakEverything(operationId, body) }
        }
    }

    /** Sends every break of [body] and collects those not refused for exactly what is broken. */
    private fun breakEverything(operationId: String, body: Map<String, Any>) {
        val operation = OpenApiContract.specOperations.single { it.operationId == operationId }
        val caller = if (operationId == "registerIdentity") TestClient() else alice
        val path = operation.template.replace("{vaultId}", vault.value.toString())
        val breaks = SchemaBreaks.of(checkNotNull(operation.body), mapper.writeValueAsString(body))

        val wrong = breaks.mapNotNull { broken ->
            val response = api.call(HttpMethod.valueOf(operation.method), path, caller, broken.body)
            val pointer = response.body?.get("errors")?.firstOrNull()?.get("pointer")?.asString()
            val named = pointer != null && (pointer.startsWith(broken.pointer) || broken.pointer.startsWith(pointer))
            "$broken: ${response.body}".takeUnless { response.status == 400 && response.code == "validation_failed" && named }
        }

        assertTrue(breaks.size > 5)
        assertTrue(wrong.isEmpty(), wrong.joinToString("\n"))
    }

    /** A valid body of every operation that takes one, and one per kind of change with all its fields. */
    private fun requests(): List<Pair<String, Map<String, Any>>> {
        val bob = api.registered().keys
        val id = Uuid.random().toString()
        val changes = listOf<TestAction.() -> Unit>(
            { create() },
            { add(bob, Role.VIEWER) },
            { setRole(bob, Role.VIEWER) },
            { record() },
            { rotate() },
            { transfer(bob) },
            { accept() },
            { write(NodeId(Uuid.random())) { it.copy(previousWriteHash = TestBlobs.random(32)) } },
            { deleteNode(NodeId(Uuid.random()), listOf(SeenSection(SectionName("general"), 1, TestBlobs.random(32)))) },
        )
        return listOf(
            "registerIdentity" to CloakApi.registration(TestClient().registration()),
            "updateCredentials" to
                CloakApi.credentials(TestProtocol.credentialsChange(alice, 1, KdfParams(TestBlobs.random(16), 131_072, 4), TestBlobs.blob(138))),
            "replaceKeys" to CloakApi.replacement(alice.device().replaceKeys(inAMinute())),
            "deleteIdentity" to CloakApi.deletion(alice.deleteIdentity(inAMinute())),
            "batchGetUserKeys" to mapOf("userIds" to listOf(id)),
            "batchGetVaults" to mapOf("items" to listOf(mapOf("vaultId" to id, "afterSeq" to 1))),
            "batchGetSectionHeaders" to mapOf("sections" to listOf(mapOf("nodeId" to id, "sectionName" to "general"))),
        ) + changes.map { "applyChanges" to CloakApi.changes(TestAction(server, alice, vault).apply(it).changes) }
    }

    @Test
    fun `unknown properties are ignored, a repeated one and a body that is no JSON are not`() {
        val body = mapper.writeValueAsString(mapOf("userIds" to listOf(Uuid.random().toString())))

        assertEquals(200, api.call(POST, "/users/keys/batch-get", alice, body.dropLast(1) + ",\"unknown\":null}").status)
        for (broken in listOf(body.dropLast(1) + "," + body.drop(1), "{", "", "[]", "$body {}", "null")) {
            assertEquals("validation_failed", api.call(POST, "/users/keys/batch-get", alice, broken).code, broken)
        }
    }

    @Test
    fun `query values are read as strictly as the contract types them`() {
        val paths = listOf(
            "/vaults?limit=0", "/vaults?limit=101", "/vaults?limit=x", "/vaults?limit=2147483648", "/vaults?cursor=nope", "/vaults?pending=maybe",
            "/vaults/{id}/log?afterSeq=0", "/vaults/{id}/log?afterSeq=x", "/vaults/{id}/log?limit=101",
            "/vaults/{id}/keys?afterVersion=0", "/vaults/{id}/keys?afterVersion=2147483648", "/vaults/{id}/keys?limit=101",
            "/vaults/{id}/sections?afterChange=-1", "/vaults/{id}/sections?limit=101",
            "/vaults/{id}/section-headers?afterChange=-1", "/vaults/{id}/section-headers?limit=1001",
            "/vaults/{id}/checkpoints/1/leaves?limit=1001", "/vaults/{id}/nodes/{id}?cursor=nope",
        )

        for (path in paths) {
            val response = api.call(HttpMethod.GET, path.replace("{id}", vault.value.toString()), alice)
            assertEquals("validation_failed", response.code, path)
            assertEquals("#/query/" + path.substringAfter('?').substringBefore('='), response["errors"][0]["pointer"].asString(), path)
        }
        for (path in listOf("log?afterSeq=1", "keys?afterVersion=1", "sections?afterChange=0", "section-headers?afterChange=0&limit=1000")) {
            assertEquals(200, api.call(HttpMethod.GET, "/vaults/${vault.value}/$path", alice).status, path)
        }
    }

    @Test
    fun `path values of another form name nothing`() {
        fun spellings(id: Uuid) = listOf(id.toString().uppercase().replaceRange(0, 1, "A"), id.toHexString(), "x")
        val node = api.applied(alice, vault) { createNode() }
        assertEquals(200, api.call(HttpMethod.GET, "/vaults/${vault.value}/nodes/${node.value}", alice).status)
        val paths = spellings(vault.value).flatMap { listOf("/vaults/$it/log", "/vaults/$it/nodes/${node.value}") } +
            spellings(node.value).map { "/vaults/${vault.value}/nodes/$it" } +
            listOf("x", "0", "-1", "01").map { "/vaults/${vault.value}/checkpoints/$it/leaves" }

        for (path in paths) assertEquals("not_found", api.call(HttpMethod.GET, path, alice).code, path)
    }
}
