package dev.voir.cloak.server.persistence

/** Most keys one statement names, so a large request never passes PostgreSQL's limit of parameters. */
private const val KEYS_PER_STATEMENT = 1_000

/**
 * Runs a query for these keys, as many at a time as one statement takes, in their order.
 *
 * @param query Reads the rows of some of the keys.
 * @return Every row, by chunk.
 */
internal inline fun <K, R> Collection<K>.inChunks(query: (List<K>) -> Iterable<R>): List<R> =
    chunked(chunkSize()).flatMap(query)

/**
 * Runs a statement for these keys, as many at a time as one statement takes, in their order.
 *
 * @param statement Changes the rows of some of the keys.
 */
internal inline fun <K> Collection<K>.forChunks(statement: (List<K>) -> Unit) {
    chunked(chunkSize()).forEach(statement)
}

/** The chunk size, reachable from the inlined [inChunks] and [forChunks]. */
@PublishedApi
internal fun chunkSize(): Int = KEYS_PER_STATEMENT
