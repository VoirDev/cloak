package dev.voir.cloak.spring

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.spring.CloakApi.Companion.b64
import dev.voir.cloak.spring.CloakApi.Companion.inAMinute
import dev.voir.cloak.spring.testhost.CloakTestApplication
import dev.voir.cloak.spring.testhost.RecordingGuard
import dev.voir.cloak.spring.web.CloakOperation
import io.micrometer.core.instrument.MeterRegistry
import io.micrometer.core.instrument.simple.SimpleMeterRegistry
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.boot.health.contributor.HealthIndicator
import org.springframework.boot.health.contributor.Status
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.boot.webmvc.test.autoconfigure.MockMvcPrint
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.HttpMethod
import org.springframework.http.HttpMethod.GET
import org.springframework.http.HttpMethod.POST
import org.springframework.http.MediaType
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.web.context.WebApplicationContext
import org.springframework.web.method.HandlerMethod
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping
import tools.jackson.databind.json.JsonMapper
import javax.sql.DataSource
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.uuid.Uuid
import kotlin.uuid.toJavaUuid

/**
 * How the starter admits requests before any operation runs: the size limit, the caller, the
 * host's guard, deleted users and the media type; and what it reports about them: logs, meters and
 * health. The request limit is set to its floor, 2MB, which the largest legitimate requests must
 * still fit.
 */
@SpringBootTest(
    classes = [CloakTestApplication::class, CloakAdmissionTest.MeteredHost::class],
    properties = [
        "cloak.max-request-size=2MB",
        "cloak.statement-timeout=1s",
        "logging.level.dev.voir.cloak.server.refusals=DEBUG",
        "logging.level.Exposed=DEBUG",
    ],
)
@AutoConfigureMockMvc(print = MockMvcPrint.NONE) // printing would read the parameters of UnreadableParameters
@ExtendWith(OutputCaptureExtension::class)
class CloakAdmissionTest {
    @Autowired
    private lateinit var mvc: MockMvc

    @Autowired
    private lateinit var mapper: JsonMapper

    @Autowired
    private lateinit var server: CloakServer

    @Autowired
    private lateinit var dataSource: DataSource

    @Autowired
    private lateinit var meters: MeterRegistry

    @Autowired
    private lateinit var guard: RecordingGuard

    @Autowired
    @Qualifier("cloak")
    private lateinit var health: HealthIndicator

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private lateinit var mappings: RequestMappingHandlerMapping

    @Autowired
    private lateinit var context: WebApplicationContext

    private lateinit var api: CloakApi

    @BeforeTest
    fun setUp() {
        api = CloakApi(mvc, mapper, server)
    }

    @Test
    fun `the starter serves every operation of the contract under its name, and nothing else`() {
        val byRoute = OpenApiContract.specOperations.associate { (it.method to OpenApiContract.normalize(it.template)) to it.operationId }
        val served = mappings.handlerMethods.flatMap { (info, handler: HandlerMethod) ->
            info.pathPatternsCondition?.patternValues.orEmpty().filter { it.startsWith("/cloak/") && it != "/cloak/v1/**" }.flatMap { path ->
                info.methodsCondition.methods.map { method ->
                    (method.name to OpenApiContract.normalize(path.removePrefix("/cloak/v1"))) to
                        handler.getMethodAnnotation(CloakOperation::class.java)?.value
                }
            }
        }

        assertEquals(byRoute, served.toMap())
        assertEquals(byRoute.size, served.size)
    }

    @Test
    fun `a path or method outside the contract gets a problem, not the host's error page`() {
        val id = Uuid.random()
        val cases = listOf(
            Triple(GET, "/nope", null), Triple(POST, "/vaults/$id/rotations", null), Triple(GET, "/vaults/$id/", null),
            Triple(GET, "/vaults/$id/changes", "POST"), Triple(POST, "/identity/credentials", "PUT"), Triple(HttpMethod.DELETE, "/identity", "GET, POST"),
            Triple(HttpMethod.PATCH, "/vaults", "GET"), Triple(GET, "/vaults/$id", null),
        )

        for ((method, path, allowed) in cases) {
            val response = api.send(method, path)
            OpenApiContract.checkSchema("Problem", response.contentAsString)
            val code = mapper.readTree(response.contentAsString)["code"].asString()
            val expected = if (allowed == null) "not_found" to 404 else "method_not_allowed" to 405
            assertEquals(expected, code to response.status, "$method $path")
            assertEquals(allowed, response.getHeader("Allow"), "$method $path")
            assertEquals("application/problem+json", response.contentType, "$method $path")
        }
    }

    @Test
    fun `a deleted user is refused by every operation of the contract, whatever the request holds`() {
        val alice = api.registered()
        assertEquals(204, api.call(POST, "/identity/deletion", alice, CloakApi.deletion(alice.deleteIdentity(inAMinute()))).status)

        for (operation in OpenApiContract.specOperations) {
            val path = operation.template
                .replace("{seq}", "1")
                .replace(Regex("\\{[^}]+}"), Uuid.random().toString())
            val response = api.call(HttpMethod.valueOf(operation.method), path, alice, operation.body?.let { "{}" })
            val expected = if (operation.operationId == "getMeta") 200 else 410
            assertEquals(expected, response.status, operation.operationId)
            if (expected == 410) assertEquals("identity_deleted", response.code, operation.operationId)
        }
    }

    @Test
    fun `the guard sees the caller and the operation only, and its refusal says when to retry`() {
        val limited = TestClient(HostUserId.of("limited-${Uuid.random()}"))
        guard.requests.clear()

        val refused = api.call(GET, "/vaults", limited)
        api.call(GET, "/meta")

        assertEquals("rate_limited", refused.code)
        assertEquals("2", refused.headers["Retry-After"])
        assertEquals(listOf(limited.hostUserId.value to "listVaults"), guard.requests.toList())
    }

    @Test
    fun `the guard learns the vault and its changes by kind before any is looked at`() {
        val greedy = api.registered(TestClient(HostUserId.of("greedy-${Uuid.random()}")))
        val vault = VaultId(Uuid.random())
        guard.changes.clear()

        val refused = api.act(greedy, vault) {
            create()
            createNode()
            write(createNode(), "login")
            setRole(author.keys, Role.VIEWER)
        }
        // Not even the form of a signature is checked before the guard was asked.
        val malformed = mapOf("type" to "accept_vault", "acceptance" to mapOf("logSeq" to 1, "keyVersion" to 1, "signature" to "%"))
        val unread = api.call(POST, "/vaults/${vault.value}/changes", greedy, mapOf("changes" to listOf(malformed)))

        assertEquals("rate_limited", refused.code)
        assertEquals("1", refused.headers["Retry-After"])
        assertEquals("rate_limited", unread.code)
        val id = vault.value.toJavaUuid()
        val kinds = mapOf("create_vault" to 1, "write_section" to 3, "member_role_set" to 1)
        val who = greedy.hostUserId.value
        assertEquals(listOf(RecordingGuard.Changes(who, id, kinds), RecordingGuard.Changes(who, id, mapOf("accept_vault" to 1))), guard.changes.toList())
        assertEquals(0, api.call(GET, "/vaults", greedy)["items"].size())
    }

    @Test
    fun `applied changes are counted by kind, refused ones are not`() {
        val alice = api.registered()
        val vault = api.vault(alice)
        fun count(kind: String) = meters.find("cloak.changes").tags("kind", kind).counter()?.count() ?: 0.0
        val before = listOf("write_section", "key_rotated", "rotate_vault", "vault_deleted").map(::count)

        api.applied(alice, vault) {
            createNode()
            createNode()
        }
        assertEquals("vault_changed", api.act(alice, vault) { rotate() }.code)
        api.applied(alice, vault) { delete() }

        val after = listOf("write_section", "key_rotated", "rotate_vault", "vault_deleted").map(::count)
        assertEquals(listOf(2.0, 0.0, 0.0, 1.0), after.zip(before) { now, then -> now - then })
    }

    @Test
    fun `a request that waits too long for a vault is told to come back`() {
        val alice = api.registered()
        val vault = api.vault(alice)

        val refused = dataSource.connection.use { other ->
            other.autoCommit = false
            other.createStatement().use { it.execute("select 1 from cloak.vaults where id = '${vault.value}' for update") }
            api.act(alice, vault) { createNode() }.also { other.rollback() }
        }

        assertEquals("busy" to 503, refused.code to refused.status)
        assertTrue(refused.headers.getValue("Retry-After").toInt() >= 1)
        api.applied(alice, vault) { createNode() }
    }

    @Test
    fun `a body over the limit is refused before it is read`() {
        val alice = api.registered()
        val body = "x".repeat(Limits.MIN_REQUEST_BYTES + 1)

        val response = api.call(POST, "/users/keys/batch-get", alice, body)
        // Without a Content-Length the body is counted while it is read.
        val chunked = api.send(POST, "/users/keys/batch-get", alice) {
            contentType(MediaType.APPLICATION_JSON).content("{\"userIds\":[" + " ".repeat(Limits.MIN_REQUEST_BYTES) + "]}")
            with { request -> UnknownLength(request) }
        }

        assertEquals("payload_too_large", response.code)
        assertEquals("no-store", response.headers["Cache-Control"])
        assertEquals("payload_too_large" to 413, mapper.readTree(chunked.contentAsString)["code"].asString() to chunked.status)
    }

    @Test
    fun `no form is parsed, and a query that cannot be is refused`() {
        val alice = api.registered()
        fun code(method: HttpMethod, path: String, type: String? = null): String {
            val response = api.send(method, path, alice) {
                type?.let { contentType(it).content("x") }
                with { request -> UnreadableParameters(request) }
            }
            return mapper.readTree(response.contentAsString)["code"].asString()
        }

        assertEquals("unsupported_media_type", code(POST, "/users/keys/batch-get", "multipart/form-data; boundary=x"))
        assertEquals("unsupported_media_type", code(HttpMethod.PUT, "/identity/credentials", "application/x-www-form-urlencoded"))
        assertEquals("validation_failed", code(GET, "/vaults"))
    }

    @Test
    fun `a request that did not pass the size limit is not served`() {
        val alice = api.registered()
        val unlimited = MockMvcBuilders.webAppContextSetup(context).build()

        val response = CloakApi(unlimited, mapper, server).send(GET, "/vaults", alice)

        assertEquals("not_found" to 404, mapper.readTree(response.contentAsString)["code"].asString() to response.status)
    }

    @Test
    fun `only JSON is read, and whatever the client accepts, JSON is what it gets`() {
        val alice = api.registered()
        val body = mapper.writeValueAsString(mapOf("userIds" to listOf(Uuid.random().toString())))

        for (type in listOf("text/plain", "application/x-www-form-urlencoded", "application/xml", "application/problem+json", "nonsense", null)) {
            val response = api.send(POST, "/users/keys/batch-get", alice) {
                type?.let { header("Content-Type", it) }
                content(body)
            }
            assertEquals("unsupported_media_type" to 415, mapper.readTree(response.contentAsString)["code"].asString() to response.status, type)
        }
        assertEquals(200, api.send(POST, "/users/keys/batch-get", alice) { header("Content-Type", "application/json; charset=utf-8").content(body) }.status)
        for (accept in listOf("application/xml", "text/html", "nonsense")) {
            for (path in listOf("/identity", "/vaults/${Uuid.random()}/log")) {
                val response = api.send(GET, path, alice) { header("Accept", accept) }
                OpenApiContract.check("GET", path, response.status, response.contentType, response.contentAsString)
                assertEquals("no-store", response.getHeader("Cache-Control"))
            }
        }
    }

    @Test
    fun `the largest rotation, section write and node deletion fit within the floor of the limit`() {
        val alice = api.registered()
        val path = "/vaults/${api.vault(alice).value}/changes"
        val envelope = mapOf("userId" to Uuid.random().toString(), "userKeyVersion" to Int.MAX_VALUE, "keyEnvelope" to b64(TestBlobs.envelope()))
        val head = mapOf("logSeq" to Long.MAX_VALUE, "logHeadHash" to b64(TestBlobs.random(32)), "writerKeyVersion" to Int.MAX_VALUE)
        val signed = head + ("signature" to b64(TestBlobs.blob(65)))
        val seen = mapOf("sectionName" to "a".repeat(64), "dataVersion" to Long.MAX_VALUE, "writeHash" to b64(TestBlobs.random(32)))
        val requests = mapOf(
            "rotation" to mapOf(
                "type" to "rotate_vault", "previousVersion" to Int.MAX_VALUE, "previousWrappedKey" to b64(TestBlobs.wrappedKey()),
                "envelopes" to List(Limits.MAX_MEMBERS_PER_VAULT) { envelope }, "throughChangeSeq" to Long.MAX_VALUE, "log" to longestEntry(),
            ),
            "write" to signed + seen - "writeHash" + mapOf(
                "type" to "write_section", "nodeId" to Uuid.random().toString(), "createsNode" to false, "vaultKeyVersion" to Int.MAX_VALUE,
                "deleted" to false, "previousWriteHash" to b64(TestBlobs.random(32)), "ciphertext" to b64(TestBlobs.ciphertext(4_095)),
            ),
            "deletion" to signed + mapOf(
                "type" to "delete_node", "nodeId" to Uuid.random().toString(), "sections" to List(Limits.MAX_SECTIONS_PER_NODE) { seen },
            ),
        )

        for ((name, change) in requests) {
            val json = mapper.writeValueAsString(mapOf("changes" to listOf(change)))
            assertTrue(json.length <= Limits.MIN_REQUEST_BYTES, "$name is ${json.length} bytes")
            assertFalse(api.call(POST, path, alice, json).status in listOf(413, 500), name)
        }
    }

    @Test
    fun `the longest log entry a page holds stays within what a batch of vaults counts on`() {
        val listed = longestEntry() + mapOf(
            "vaultKind" to "personal", "authorUserId" to Uuid.random().toString(), "entryHash" to b64(TestBlobs.random(32)),
            "createdAt" to "2026-12-28T10:00:00.123456789Z",
        )

        val bytes = mapper.writeValueAsString(listed).length

        // `Limits` sizes a batch of 100 vaults with 50 entries each by this number.
        assertTrue(bytes <= 1_200, "$bytes bytes")
    }

    @Test
    fun `refusals and failures are logged by operation, never by who or what`(output: CapturedOutput) {
        val mallory = TestClient()
        val forged = CloakApi.registration(mallory.registration()) + ("signature" to b64(TestBlobs.blob(65)))
        val failing = TestClient(HostUserId.of("failing-${Uuid.random()}"))
        val vault = Uuid.random()

        assertEquals("bad_signature", api.call(POST, "/identity", mallory, forged).code)
        assertEquals("not_found", api.call(GET, "/vaults/X$vault/log", mallory).code)
        assertEquals("not_found", api.send(GET, "/nope/$vault", mallory).let { mapper.readTree(it.contentAsString)["code"].asString() })
        val failure = api.call(GET, "/vaults/$vault/log", failing)

        assertTrue("Cloak refused registerIdentity: bad_signature" in output.out, output.out)
        assertTrue("Cloak refused listVaultLog: not_found" in output.out, output.out)
        assertEquals("internal_error", failure.code)
        val traceId = failure["traceId"].asString()
        assertTrue("Cloak request GET /cloak/v1/vaults/{vaultId}/log (listVaultLog) failed [traceId=$traceId]" in output.all, output.all)
        for (id in listOf(mallory.hostUserId.value, mallory.id.value.toString(), failing.hostUserId.value, failing.id.value.toString(), vault.toString())) {
            assertFalse(id in output.all, id)
        }
    }

    @Test
    fun `a host that could not end other sessions is told of it without who it was`(output: CapturedOutput) {
        val clinging = api.registered(TestClient(HostUserId.of("clinging-${Uuid.random()}")))

        assertEquals(200, api.call(POST, "/identity/keys", clinging, CloakApi.replacement(clinging.replaceKeys(inAMinute()))).status)

        assertTrue("did not end the other sessions" in output.out, output.out)
        assertTrue("RecordingOtherSessions" in output.all, output.all)
        assertFalse(clinging.hostUserId.value in output.all, output.all)
    }

    @Test
    fun `every refused request is counted once, also before its operation`() {
        fun count(code: String) = meters.find("cloak.refusals").tags("code", code).counter()?.count() ?: 0.0
        val alice = api.registered()
        val vault = api.vault(alice)
        val cases = mapOf<String, () -> CloakApi.Response>(
            "unauthenticated" to { api.call(GET, "/identity") },
            "rate_limited" to { api.call(GET, "/vaults", TestClient(HostUserId.of("limited-${Uuid.random()}"))) },
            "payload_too_large" to { api.call(POST, "/users/keys/batch-get", alice, "x".repeat(Limits.MIN_REQUEST_BYTES + 1)) },
            "validation_failed" to { api.call(POST, "/users/keys/batch-get", alice, "{") },
            "not_found" to { api.call(GET, "/vaults/${Uuid.random()}/log", alice) },
            "log_rejected" to { api.act(alice, vault) { remove(author.keys) } },
            "internal_error" to { api.call(GET, "/vaults", TestClient(HostUserId.of("failing-${Uuid.random()}"))) },
        )

        for ((code, send) in cases) {
            val before = count(code)
            assertEquals(code, send().code)
            assertEquals(before + 1, count(code), code)
        }
    }

    @Test
    fun `meters never carry an id`() {
        val alice = api.registered()
        val vault = api.vault(alice)
        api.join(alice, vault, api.registered(), Role.VIEWER)
        api.applied(alice, api.vault(alice)) { rotate() }
        api.call(GET, "/vaults/${Uuid.random()}/log", alice)

        assertNotNull(meters.find("cloak.requests").tags("operation", "listVaultLog", "outcome", "not_found").timer())
        assertNotNull(meters.find("cloak.requests").tags("operation", "applyChanges", "outcome", "ok").timer())
        val codes = CloakErrorCode.entries.map { it.code }.toSet() + "ok"
        val operations = OpenApiContract.specOperations.map { it.operationId }.toSet()
        val types = setOf("create_vault", "add_member", "rotate_vault", "accept_vault", "write_section", "delete_node")
        for (meter in meters.meters.filter { it.id.name.startsWith("cloak.") }) {
            for (tag in meter.id.tags) {
                val allowed = when (tag.key) {
                    "operation" -> operations
                    "outcome", "code" -> codes
                    "kind" -> LogEntryKind.entries.map { it.code }.toSet() + types
                    else -> emptySet()
                }
                assertTrue(tag.value in allowed, "${meter.id.name} tag ${tag.key}=${tag.value}")
            }
        }
    }

    @Test
    fun `health is up with no detail while the schema is current`() {
        val result = assertNotNull(health.health())

        assertEquals(Status.UP, result.status)
        assertTrue(result.details.isEmpty())
    }

    /** A log entry with every field a client sends at its longest. */
    private fun longestEntry(): Map<String, Any> =
        mapOf(
            "seq" to Long.MAX_VALUE, "kind" to "member_keys_replaced", "subjectUserId" to Uuid.random().toString(), "role" to "viewer",
            "keyVersion" to Int.MAX_VALUE, "subjectKeys" to b64(TestBlobs.random(32)), "subjectKeyVersion" to Int.MAX_VALUE,
            "keyCommitment" to b64(TestBlobs.random(32)), "checkpoint" to b64(TestBlobs.random(32)), "authorKeyVersion" to Int.MAX_VALUE,
            "signature" to b64(TestBlobs.blob(65)),
            "confirmationSignature" to b64(TestBlobs.blob(65)),
        )

    /** The test host's meter registry. */
    @Configuration(proxyBeanMethods = false)
    class MeteredHost {
        @Bean
        fun meterRegistry(): MeterRegistry = SimpleMeterRegistry()
    }
}
