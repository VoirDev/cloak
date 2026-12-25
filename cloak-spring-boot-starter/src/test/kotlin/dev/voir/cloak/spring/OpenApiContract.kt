package dev.voir.cloak.spring

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.ObjectNode
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory
import com.networknt.schema.JsonSchemaFactory
import com.networknt.schema.SchemaLocation
import com.networknt.schema.SpecVersion
import java.io.File
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The OpenAPI contract, used to check that every response the starter sends has a status the
 * spec lists for that operation and a body that matches its schema.
 */
object OpenApiContract {
    private const val DOCUMENT_URI = "https://cloak.test/openapi.json"
    private val json = ObjectMapper()
    private val document: JsonNode =
        ObjectMapper(YAMLFactory()).readTree(File(System.getProperty("cloak.openapi")))
    private val factory = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V202012) { builder ->
        builder.schemaLoaders { it.schemas(mapOf(DOCUMENT_URI to json.writeValueAsString(document))) }
    }

    /** Path items as (path regex, path item), literal paths first, as Spring routes them. */
    private val operations = document["paths"].properties()
        .sortedBy { (template, _) -> template.count { it == '{' } }
        .map { (template, item) -> Regex("^" + template.replace(Regex("\\{[^}]+}"), "[^/]+") + "$") to item }

    /**
     * Fails unless [status] and [body] match what the spec declares for [method] [path].
     *
     * @param path Request path relative to `/cloak/v1`, without query.
     */
    fun check(method: String, path: String, status: Int, contentType: String?, body: String) {
        val item = operations.firstOrNull { it.first.matches(path) }?.second ?: fail("No spec path matches $path")
        val operation = item[method.lowercase()] ?: fail("The spec has no $method $path")
        var response = operation["responses"][status.toString()] ?: fail("The spec lists no $status for $method $path")
        response["\$ref"]?.let { response = resolve(it.asText()) }
        val content = response["content"]
        if (content == null) {
            assertTrue(body.isEmpty(), "$method $path $status must have no body")
            return
        }
        val media = content.properties().firstOrNull { contentType?.startsWith(it.key) == true }
            ?: fail("$method $path $status returned $contentType, the spec says ${content.properties().map { it.key }}")
        val schemaRef = media.value["schema"]["\$ref"]?.asText() ?: fail("Inline response schemas are not supported")
        val errors = factory.getSchema(SchemaLocation.of(DOCUMENT_URI + schemaRef)).validate(json.readTree(body))
        assertTrue(errors.isEmpty(), "$method $path $status does not match $schemaRef: $errors\n$body")
    }

    /**
     * Fails unless [body] matches a schema of the contract.
     *
     * @param schema Its name in `components/schemas`.
     */
    fun checkSchema(schema: String, body: String) {
        val errors = factory.getSchema(SchemaLocation.of("$DOCUMENT_URI#/components/schemas/$schema")).validate(json.readTree(body))
        assertTrue(errors.isEmpty(), "Does not match $schema: $errors\n$body")
    }

    /**
     * A schema of the contract with its references resolved and `allOf` merged, one level deep.
     *
     * @param schema The schema or a reference.
     * @return The merged schema.
     */
    fun flatten(schema: JsonNode): ObjectNode {
        val merged = json.createObjectNode()
        schema["\$ref"]?.let { merged.setAll<ObjectNode>(flatten(resolve(it.asText()))) }
        schema["allOf"]?.forEach { merged.setAll<ObjectNode>(flatten(it)) }
        schema.properties().filter { it.key != "\$ref" && it.key != "allOf" }.forEach { merged.set<JsonNode>(it.key, it.value) }
        return merged
    }

    /**
     * The numbers the contract gives as the example of each property of a schema.
     *
     * @param schema Its name in `components/schemas`.
     * @return Property name to example.
     */
    fun examples(schema: String): Map<String, Long> =
        resolve("#/components/schemas/$schema")["properties"].properties().associate { (name, property) -> name to property["examples"][0].asLong() }

    /** The codes of `ErrorCode`. */
    val errorCodes: List<String> by lazy { resolve("#/components/schemas/ErrorCode")["enum"].map { it.asText() } }

    /**
     * One operation of the spec.
     *
     * @property method HTTP method.
     * @property template Path template relative to `/cloak/v1`.
     * @property operationId The operation's `operationId`.
     * @property body Schema of the request body, if it takes one.
     */
    data class Operation(val method: String, val template: String, val operationId: String, val body: JsonNode?)

    /** Every operation of the spec. */
    val specOperations: List<Operation> by lazy {
        document["paths"].properties().flatMap { (template, item) ->
            item.properties().filter { it.key in setOf("get", "put", "post", "patch", "delete") }.map { (method, operation) ->
                Operation(method.uppercase(), template, operation["operationId"].asText(), operation["requestBody"]?.get("content")?.get("application/json")?.get("schema"))
            }
        }
    }

    /**
     * A path template with its variables unnamed, so templates that name them differently compare.
     *
     * @param template Path template relative to `/cloak/v1`.
     * @return The template with every `{name}` as `{}`.
     */
    fun normalize(template: String): String = template.replace(Regex("\\{[^}]+}"), "{}")

    private fun resolve(ref: String): JsonNode =
        ref.removePrefix("#/").split("/").fold(document) { node, key -> node[key] }
}
