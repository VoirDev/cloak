package dev.voir.cloak.server.meta

import kotlin.time.Instant

/**
 * Capabilities and limits of this server (`GET /meta`).
 *
 * @property apiVersion Version of the OpenAPI contract.
 * @property protocolVersion Version of the signing and encoding rules.
 * @property cryptoSuites Accepted crypto suites.
 * @property blobFormats Blob format versions the server accepts.
 * @property limits Size limits.
 * @property now The server's clock, from which a client counts how long its statements are valid.
 */
public data class Meta(
    /** Version of the OpenAPI contract. */
    public val apiVersion: String,
    /** Version of the signing and encoding rules. */
    public val protocolVersion: Int,
    /** Accepted crypto suites. */
    public val cryptoSuites: List<Int>,
    /** Blob formats the server accepts. */
    public val blobFormats: List<Int>,
    /** Size limits. */
    public val limits: Limits,
    /** The server's clock. */
    public val now: Instant,
)
