package dev.voir.cloak.spring

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.ArrayNode
import com.fasterxml.jackson.databind.node.JsonNodeFactory
import com.fasterxml.jackson.databind.node.ObjectNode
import dev.voir.cloak.server.testing.TestBlobs
import kotlin.uuid.Uuid

/** Breaks every keyword of a request schema, one at a time, in a body that is valid otherwise. */
object SchemaBreaks {
    private val mapper = ObjectMapper()
    private val nodes = JsonNodeFactory.instance

    /** Keywords that hold for every value or say nothing about one. */
    private val notes = setOf("description", "example", "examples", "contentEncoding", "discriminator", "mapping")

    /** The keywords broken here; any other in the contract needs a case. */
    private val known = setOf(
        "type", "format", "enum", "const", "pattern", "minLength", "maxLength", "minimum", "maximum", "minItems", "maxItems", "uniqueItems",
        "required", "properties", "items", "oneOf",
    )

    /**
     * A broken body.
     *
     * @property pointer JSON Pointer of the broken value.
     * @property rule The keyword broken and how.
     * @property body The body.
     */
    data class Break(val pointer: String, val rule: String, val body: String) {
        /** Names the case without its body. */
        override fun toString(): String = "$pointer $rule"
    }

    /**
     * Every break of [body] under [schema].
     *
     * @param schema The request's schema.
     * @param body A valid body, as JSON.
     * @return The broken bodies.
     */
    fun of(schema: JsonNode, body: String): List<Break> = breaks(schema, mapper.readTree(body), "")
        .map { (pointer, rule, value) -> Break(pointer, rule, mapper.writeValueAsString(value)) }

    /** The broken forms of [value] itself and of everything in it, as pointer, rule and value. */
    private fun breaks(schema: JsonNode, value: JsonNode, pointer: String): List<Triple<String, String, JsonNode>> {
        val flat = OpenApiContract.flatten(schema)
        flat["oneOf"]?.let { return breaks(variant(it, value), value, pointer) }
        val unknown = flat.fieldNames().asSequence().toSet() - known - notes
        check(unknown.isEmpty()) { "No break for $unknown at $pointer" }
        val own = when (flat["type"].asText()) {
            "string" -> strings(flat, value.asText())
            "integer" -> integers(flat)
            "boolean" -> listOf("type" to nodes.textNode("true"), "type" to nodes.numberNode(1))
            "array" -> arrays(flat, value as ArrayNode)
            "object" -> objects(flat, value as ObjectNode)
            else -> error("No break for type ${flat["type"]} at $pointer")
        }
        val inner = when (value) {
            is ObjectNode -> value.properties().flatMap { (name, field) ->
                breaks(checkNotNull(flat["properties"][name]) { "$pointer/$name is not in the contract" }, field, "$pointer/$name")
                    .map { (at, rule, broken) -> Triple(at, rule, value.deepCopy().set<ObjectNode>(name, broken) as JsonNode) }
            }
            is ArrayNode -> value.firstOrNull()?.let { first ->
                breaks(flat["items"], first, "$pointer/0").map { (at, rule, broken) -> Triple(at, rule, value.deepCopy().apply { set(0, broken) } as JsonNode) }
            }.orEmpty()
            else -> emptyList()
        }
        return (own + ("null" to nodes.nullNode())).map { (rule, broken) -> Triple(pointer, rule, broken) } + inner
    }

    /** The variant of a `oneOf` that [value]'s `type` names. */
    private fun variant(variants: JsonNode, value: JsonNode): JsonNode =
        variants.single { OpenApiContract.flatten(it)["properties"]["type"]["enum"].single() == value["type"] }

    /** Broken strings; those of a wrong length start as [valid] does, so a blob keeps its format byte. */
    private fun strings(schema: ObjectNode, valid: String): List<Pair<String, JsonNode>> = buildList {
        fun sized(length: Int) = nodes.textNode(valid.take(2.coerceAtMost(length)).padEnd(length.coerceAtLeast(0), 'A'))
        add("type" to nodes.numberNode(7))
        add("type" to nodes.booleanNode(true))
        schema["enum"]?.let {
            add("enum" to nodes.textNode("nope"))
            add("enum" to nodes.textNode(""))
            add("enum" to nodes.textNode(it.first().asText().uppercase()))
            add("enum" to nodes.numberNode(0))
        }
        schema["const"]?.let { add("const" to nodes.textNode("nope")) }
        schema["pattern"]?.let { add("pattern" to nodes.textNode("%".repeat(schema["minLength"]?.asInt() ?: 1))) }
        if (schema["format"]?.asText() == "uuid") {
            val id = Uuid.random()
            for (spelling in listOf("x", id.toString().uppercase().replaceRange(0, 1, "A"), id.toHexString(), java.util.Base64.getEncoder().encodeToString(id.toByteArray()))) {
                add("format $spelling" to nodes.textNode(spelling))
            }
        }
        schema["minLength"]?.let { add("minLength" to sized(it.asInt() - 1)) }
        schema["maxLength"]?.let { add("maxLength" to sized(it.asInt() + 1)) }
        // Four characters more or less keep base64url decodable, so only the size is wrong.
        schema["maxLength"]?.let { add("maxLength + 4" to sized(it.asInt() + 4)) }
        schema["minLength"]?.asInt()?.takeIf { it > 4 }?.let { add("minLength - 4" to sized(it - 4)) }
    }

    /** Broken integers. */
    private fun integers(schema: ObjectNode): List<Pair<String, JsonNode>> = buildList {
        add("type" to nodes.textNode("1"))
        add("type" to nodes.numberNode(1.5))
        add("type" to nodes.booleanNode(true))
        add("format" to if (schema["format"].asText() == "int32") nodes.numberNode(Int.MAX_VALUE + 1L) else nodes.numberNode(Long.MAX_VALUE.toBigInteger().inc()))
        schema["minimum"]?.let { add("minimum" to nodes.numberNode(it.asLong() - 1)) }
        schema["maximum"]?.let { add("maximum" to nodes.numberNode(it.asLong() + 1)) }
        schema["const"]?.let { add("const" to nodes.numberNode(it.asLong() + 1)) }
        schema["enum"]?.let { add("enum" to nodes.numberNode(it.maxOf(JsonNode::asLong) + 1)) }
    }

    /** Broken arrays. */
    private fun arrays(schema: ObjectNode, value: ArrayNode): List<Pair<String, JsonNode>> = buildList {
        add("type" to nodes.objectNode())
        add("type" to nodes.textNode("a"))
        add("null item" to value.deepCopy().addNull())
        schema["minItems"]?.let { add("minItems" to nodes.arrayNode()) }
        val first = value.firstOrNull() ?: return@buildList
        schema["maxItems"]?.let { most ->
            val items = OpenApiContract.flatten(schema["items"])
            val tooMany = nodes.arrayNode()
            repeat(most.asInt() + 1) {
                when {
                    schema["uniqueItems"] == null -> tooMany.add(first)
                    items["format"]?.asText() == "uuid" -> tooMany.add(Uuid.random().toString())
                    else -> tooMany.add(CloakApi.b64(TestBlobs.random(32)))
                }
            }
            add("maxItems" to tooMany)
        }
        if (schema["uniqueItems"]?.asBoolean() == true) add("uniqueItems" to value.deepCopy().add(first))
    }

    /** Broken objects: another type, or a required property missing. */
    private fun objects(schema: ObjectNode, value: ObjectNode): List<Pair<String, JsonNode>> =
        listOf("type" to nodes.arrayNode(), "type" to nodes.textNode("a")) +
            schema["required"].map { "required ${it.asText()}" to value.deepCopy().apply { remove(it.asText()) } }
}
