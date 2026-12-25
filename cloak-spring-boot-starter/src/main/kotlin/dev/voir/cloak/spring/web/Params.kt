package dev.voir.cloak.spring.web

import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.spring.web.mapping.Wire
import kotlin.uuid.Uuid

/** Parsing of path and query parameters. */
internal object Params {
    /** A vault id from the path; a malformed one cannot name anything, so it answers `not_found`. */
    fun vault(value: String): VaultId = VaultId(pathId(value, "vault"))

    /** A node id from the path; a malformed one answers `not_found`. */
    fun node(value: String): NodeId = NodeId(pathId(value, "node"))

    /**
     * Parses the page parameters.
     *
     * @param limit `limit` query value.
     * @param cursor `cursor` query value.
     * @return The page request.
     */
    fun page(limit: String?, cursor: String?): PageRequest = PageRequest(limit(limit), cursor)

    /**
     * Parses the page size.
     *
     * @param limit `limit` query value.
     * @return The size, or the default.
     */
    fun limit(limit: String?): Int = queryInt(limit, "limit", minimum = 1) ?: PageRequest.DEFAULT_LIMIT

    /**
     * Parses the page size of an index listing, whose default is its largest page.
     *
     * @param limit `limit` query value.
     * @return The size, or the default.
     */
    fun indexLimit(limit: String?): Int = queryInt(limit, "limit", minimum = 1) ?: PageRequest.MAX_INDEX_LIMIT

    /**
     * Parses a log `seq` from the path; a malformed one names no checkpoint.
     *
     * @param value Path value.
     * @return The `seq`.
     */
    fun checkpointSeq(value: String): Long = value.toLongOrNull()?.takeIf { it >= 1 } ?: throw notFound("checkpoint")

    /**
     * Parses an optional boolean from the query; absent is `false`.
     *
     * @param value Query value.
     * @param name Parameter name.
     * @return The value.
     */
    fun queryFlag(value: String?, name: String): Boolean =
        when (value) {
            null, "false" -> false
            "true" -> true
            else -> throw Wire.invalid("#/query/$name", "type", "Must be true or false.")
        }

    /**
     * Parses an optional number from the query.
     *
     * @param value Query value.
     * @param name Parameter name.
     * @param minimum Least value the contract allows.
     * @return The value, or `null`.
     */
    fun queryLong(value: String?, name: String, minimum: Long): Long? {
        if (value == null) return null
        val number = value.toLongOrNull() ?: throw Wire.invalid("#/query/$name", "type", "Must be an integer.")
        if (number < minimum) throw Wire.invalid("#/query/$name", "minimum", "Must be at least $minimum.")
        return number
    }

    /**
     * Parses an optional 32-bit number from the query.
     *
     * @param value Query value.
     * @param name Parameter name.
     * @param minimum Least value the contract allows.
     * @return The value, or `null`.
     */
    fun queryInt(value: String?, name: String, minimum: Int): Int? {
        val number = queryLong(value, name, minimum.toLong()) ?: return null
        if (number > Int.MAX_VALUE) throw Wire.invalid("#/query/$name", "type", "Must be a 32-bit integer.")
        return number.toInt()
    }

    /**
     * A `not_found` problem for a malformed path value, worded like the core's.
     *
     * @param what Kind of resource.
     * @return The exception to throw.
     */
    fun notFound(what: String): RequestRefusal =
        RequestRefusal(CloakException(CloakErrorCode.NOT_FOUND, "The $what does not exist or is not visible to you."))

    /**
     * Parses an id from the path in its canonical form only, lowercase and hyphenated as the
     * contract writes it; any other spelling names nothing and answers `not_found`.
     *
     * @param value Path value.
     * @param what Kind of resource, for the problem's detail.
     * @return The id.
     */
    private fun pathId(value: String, what: String): Uuid = Wire.canonicalUuid(value) ?: throw notFound(what)
}
