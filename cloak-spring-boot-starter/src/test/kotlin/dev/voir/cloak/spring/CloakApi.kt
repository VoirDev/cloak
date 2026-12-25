package dev.voir.cloak.spring

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.identity.domain.DeleteIdentityCommand
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.RegisterIdentityCommand
import dev.voir.cloak.server.identity.domain.ReplaceKeysCommand
import dev.voir.cloak.server.identity.domain.UpdateCredentialsCommand
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.testing.TestAction
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.vault.domain.AcceptanceSignature
import dev.voir.cloak.server.vault.domain.LogEntryInput
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import dev.voir.cloak.server.vault.domain.VersionEnvelope
import dev.voir.cloak.spring.testhost.CloakTestApplication
import java.time.Instant
import kotlin.io.encoding.Base64
import kotlin.uuid.Uuid
import kotlinx.io.bytestring.ByteString
import org.springframework.http.HttpMethod
import org.springframework.http.HttpMethod.POST
import org.springframework.http.MediaType
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper

/**
 * Calls the starter through MockMvc like an HTTP client would, and checks every response
 * against the OpenAPI contract before returning it.
 *
 * @property server The host's server, which [TestAction] reads heads from.
 * @property servletPath Path the host maps its dispatcher servlet to (`spring.mvc.servlet.path`),
 * or empty for the root.
 */
class CloakApi(
    private val mvc: MockMvc,
    private val mapper: JsonMapper,
    private val server: CloakServer,
    private val servletPath: String = "",
) {
    /**
     * A response.
     *
     * @property status HTTP status.
     * @property body Parsed JSON body, or `null` when empty.
     * @property headers Response headers.
     */
    data class Response(val status: Int, val body: JsonNode?, val headers: Map<String, String>) {
        /** Field of the body. */
        operator fun get(field: String): JsonNode = checkNotNull(checkNotNull(body)[field]) { "No $field in $body" }

        /** Whether the body has a field. */
        fun has(field: String): Boolean = checkNotNull(body).has(field)

        /** The problem code, for an error response. */
        val code: String get() = this["code"].asString()
    }

    /** Sends one request; [path] is relative to `/cloak/v1` and may carry a query. */
    fun call(method: HttpMethod, path: String, user: TestClient? = null, body: Any? = null): Response {
        val result = send(method, path, user) {
            body?.let { contentType(MediaType.APPLICATION_JSON).content(if (it is String) it else mapper.writeValueAsString(it)) }
        }
        OpenApiContract.check(method.name(), path.substringBefore('?'), result.status, result.contentType, result.contentAsString)
        return Response(
            status = result.status,
            body = result.contentAsString.takeIf { it.isNotEmpty() }?.let(mapper::readTree),
            headers = result.headerNames.associateWith { result.getHeader(it).orEmpty() },
        )
    }

    /** Sends one request that may be outside the contract, unchecked. */
    fun send(method: HttpMethod, path: String, user: TestClient? = null, change: MockHttpServletRequestBuilder.() -> Unit = {}): MockHttpServletResponse {
        val request = MockMvcRequestBuilders.request(method, "$servletPath/cloak/v1$path").servletPath(servletPath)
        user?.let { request.header(CloakTestApplication.USER_HEADER, it.hostUserId.value) }
        return mvc.perform(request.apply(change)).andReturn().response
    }

    /** Registers a new user. */
    fun registered(user: TestClient = TestClient()): TestClient =
        user.also { check(call(POST, "/identity", it, registration(it.registration())).status == 201) }

    /** Sends changes of a vault by [user] and returns the answer. */
    fun act(user: TestClient, vault: VaultId, build: TestAction.() -> Unit): Response =
        change(user, vault, TestAction(server, user, vault).apply(build).changes)

    /** Sends changes of a vault. */
    fun change(user: TestClient, vault: VaultId, changes: List<CloakChange>): Response =
        call(POST, "/vaults/${vault.value}/changes", user, changes(changes))

    /** Sends changes that must be applied; returns what [build] does. */
    fun <T> applied(user: TestClient, vault: VaultId, build: TestAction.() -> T): T {
        val action = TestAction(server, user, vault)
        val result = action.build()
        val response = change(user, vault, action.changes)
        check(response.status == 200) { "refused: ${response.body}" }
        return result
    }

    /** Creates a vault. */
    fun vault(owner: TestClient, kind: VaultKind = VaultKind.SHARED): VaultId =
        VaultId(Uuid.random()).also { applied(owner, it) { create(kind) } }

    /** Invites a person, who accepts. */
    fun join(owner: TestClient, vault: VaultId, user: TestClient, role: Role) {
        applied(owner, vault) { add(user.keys, role) }
        applied(user, vault) { accept() }
    }

    /** Wire forms of what [TestClient] and [TestAction] build, written from the contract. */
    companion object {
        private val base64 = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)

        /** A minute from now in Unix seconds: until when a signed request is good. */
        fun inAMinute(): Long = Instant.now().epochSecond + 60

        fun b64(value: ByteString): String = base64.encode(value.toByteArray())

        fun bytes(value: String): ByteString = ByteString(base64.decode(value))

        /** A JSON object of the fields that have a value, in their wire form. */
        fun json(vararg fields: Pair<String, Any?>): Map<String, Any> =
            buildMap { for ((name, value) in fields) wire(value)?.let { put(name, it) } }

        /** The wire form of a value. */
        private fun wire(value: Any?): Any? =
            when (value) {
                is ByteString -> b64(value)
                is VaultId -> value.value.toString()
                is NodeId -> value.value.toString()
                is UserId -> value.value.toString()
                is Role -> value.code
                is VaultKind -> value.code
                is List<*> -> value.map(::wire)
                else -> value
            }

        fun kdf(kdf: KdfParams): Map<String, Any> =
            json("algorithm" to "argon2id", "salt" to kdf.salt, "memoryKib" to kdf.memoryKib, "iterations" to kdf.iterations, "parallelism" to kdf.parallelism)

        fun registration(command: RegisterIdentityCommand): Map<String, Any> =
            json(
                "cryptoSuite" to command.cryptoSuite,
                "encryptionPublicKey" to command.encryptionPublicKey,
                "signingPublicKey" to command.signingPublicKey,
                "recoverySigningPublicKey" to command.recoverySigningPublicKey,
                "signature" to command.signature,
                "kdf" to kdf(command.kdf),
                "privateKeyBundle" to command.privateKeyBundle,
                "recoveryKeyBundle" to command.recoveryKeyBundle,
            )

        fun credentials(command: UpdateCredentialsCommand): Map<String, Any> =
            json(
                "keyVersion" to command.keyVersion,
                "expectedCredentialsVersion" to command.expectedCredentialsVersion,
                "kdf" to kdf(command.kdf),
                "privateKeyBundle" to command.privateKeyBundle,
                "signature" to command.signature,
            )

        fun replacement(command: ReplaceKeysCommand): Map<String, Any> =
            json(
                "expectedKeyVersion" to command.expectedKeyVersion,
                "encryptionPublicKey" to command.encryptionPublicKey,
                "signingPublicKey" to command.signingPublicKey,
                "recoverySigningPublicKey" to command.recoverySigningPublicKey,
                "signature" to command.signature,
                "recoverySignature" to command.recoverySignature,
                "notAfter" to command.notAfter,
                "replacementSignature" to command.replacementSignature,
                "kdf" to kdf(command.kdf),
                "privateKeyBundle" to command.privateKeyBundle,
                "recoveryKeyBundle" to command.recoveryKeyBundle,
            )

        fun deletion(command: DeleteIdentityCommand): Map<String, Any> =
            json(
                "keyVersion" to command.keyVersion,
                "credentialsVersion" to command.credentialsVersion,
                "notAfter" to command.notAfter,
                "signature" to command.signature,
                "recoverySignature" to command.recoverySignature,
            )

        fun changes(changes: List<CloakChange>): Map<String, Any> = mapOf("changes" to changes.map(::change))

        fun change(change: CloakChange): Map<String, Any> =
            when (change) {
                is CloakChange.CreateVault -> json(
                    "type" to "create_vault",
                    "keyEnvelope" to change.keyEnvelope,
                    "log" to log(change.log),
                    "acceptance" to acceptance(change.acceptance),
                )
                is CloakChange.AppendEntry -> json("type" to "append_entry", "log" to log(change.log))
                is CloakChange.AddMember -> json("type" to "add_member", "keyEnvelopes" to change.keyEnvelopes.map(::envelope), "log" to log(change.log))
                is CloakChange.RotateVault -> json(
                    "type" to "rotate_vault",
                    "previousVersion" to change.previousVersion,
                    "previousWrappedKey" to change.previousWrappedKey,
                    "envelopes" to change.envelopes.map {
                        json("userId" to it.userId, "userKeyVersion" to it.userKeyVersion, "keyEnvelope" to it.keyEnvelope)
                    },
                    "throughChangeSeq" to change.throughChangeSeq,
                    "log" to log(change.log),
                )
                is CloakChange.AcceptVault -> json("type" to "accept_vault", "acceptance" to acceptance(change.acceptance))
                is CloakChange.WriteSection -> json(
                    "type" to "write_section",
                    "nodeId" to change.input.nodeId,
                    "createsNode" to change.createsNode,
                    "sectionName" to change.input.sectionName.value,
                    "vaultKeyVersion" to change.input.vaultKeyVersion,
                    "dataVersion" to change.input.dataVersion,
                    "deleted" to change.input.deleted,
                    "logSeq" to change.input.logSeq,
                    "logHeadHash" to change.input.logHeadHash,
                    "previousWriteHash" to change.input.previousWriteHash,
                    "writerKeyVersion" to change.input.writerKeyVersion,
                    "ciphertext" to change.input.ciphertext,
                    "signature" to change.input.signature,
                )
                is CloakChange.DeleteNode -> json(
                    "type" to "delete_node",
                    "nodeId" to change.nodeId,
                    "sections" to change.sections.map {
                        json("sectionName" to it.sectionName.value, "dataVersion" to it.dataVersion, "writeHash" to it.writeHash)
                    },
                    "logSeq" to change.logSeq,
                    "logHeadHash" to change.logHeadHash,
                    "writerKeyVersion" to change.writerKeyVersion,
                    "signature" to change.signature,
                )
            }

        private fun acceptance(acceptance: AcceptanceSignature): Map<String, Any> =
            json("logSeq" to acceptance.logSeq, "keyVersion" to acceptance.keyVersion, "signature" to acceptance.signature)

        private fun envelope(envelope: VersionEnvelope): Map<String, Any> =
            json("keyVersion" to envelope.keyVersion, "keyEnvelope" to envelope.keyEnvelope)

        private fun log(entry: LogEntryInput): Map<String, Any> =
            json(
                "seq" to entry.seq,
                "kind" to entry.kind.code,
                "vaultKind" to entry.vaultKind,
                "subjectUserId" to entry.subjectUserId,
                "role" to entry.role,
                "keyVersion" to entry.keyVersion,
                "subjectKeys" to entry.subjectKeys,
                "subjectKeyVersion" to entry.subjectKeyVersion,
                "keyCommitment" to entry.keyCommitment,
                "checkpoint" to entry.checkpoint,
                "authorKeyVersion" to entry.authorKeyVersion,
                "signature" to entry.signature,
                "confirmationSignature" to entry.confirmationSignature,
            )
    }
}
