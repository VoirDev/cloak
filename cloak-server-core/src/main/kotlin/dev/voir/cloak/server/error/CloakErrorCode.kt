package dev.voir.cloak.server.error

/**
 * Stable error codes of the Cloak API (`ErrorCode` in the OpenAPI spec).
 *
 * Adapters render each one as an RFC 9457 problem with type `urn:cloak:problem:<code>`.
 *
 * @property code Stable wire value; never rename or reuse one.
 * @property status HTTP status the API contract assigns to this code.
 * @property title Short summary, the same for every occurrence.
 */
public enum class CloakErrorCode(
    /** Stable wire value. */
    public val code: String,
    /** HTTP status assigned by the API contract. */
    public val status: Int,
    /** Short summary for the problem `title`. */
    public val title: String,
) {
    /** The request breaks a validation rule; see [CloakException.fieldErrors]. */
    VALIDATION_FAILED("validation_failed", 400, "Validation failed"),

    /** A signature does not verify against the signer's key. */
    BAD_SIGNATURE("bad_signature", 400, "Bad signature"),

    /** A log entry breaks a rule of `PROTOCOL.md` §7; see [CloakException.reason]. */
    LOG_REJECTED("log_rejected", 400, "Log entry rejected"),

    /** No valid host session. Raised by adapters, never by the core. */
    UNAUTHENTICATED("unauthenticated", 401, "Authentication required"),

    /** The caller's role is too weak; see [CloakException.role] for the one needed. */
    ROLE_REQUIRED("role_required", 403, "Stronger role required"),

    /** The caller, or the member in [CloakException.userId], has not accepted the vault with their current keys (`PROTOCOL.md` §12.4). */
    NOT_ACCEPTED("not_accepted", 403, "Vault not accepted"),

    /** Missing, or not visible to the caller. */
    NOT_FOUND("not_found", 404, "Not found"),

    /** The caller, or the user to add, has no identity yet. */
    IDENTITY_REQUIRED("identity_required", 404, "Identity required"),

    /** The path does not have this method. */
    METHOD_NOT_ALLOWED("method_not_allowed", 405, "Method not allowed"),

    /** A vault or node with this id exists, a signing key is registered, or the user is already a member. */
    ALREADY_EXISTS("already_exists", 409, "Already exists"),

    /** The vault is not as the request says: its log, key, sections or nodes changed. */
    VAULT_CHANGED("vault_changed", 409, "Vault changed"),

    /** Credentials changed on another device; see [CloakException.currentVersion]. */
    CREDENTIALS_VERSION_CONFLICT("credentials_version_conflict", 409, "Credentials version conflict"),

    /** Keys were replaced on another device, or by the user in [CloakException.userId]; see [CloakException.currentVersion]. */
    IDENTITY_VERSION_CONFLICT("identity_version_conflict", 409, "Identity version conflict"),

    /** The caller owns a vault with another member who is not deleted, or has not left one they accepted; see [CloakException.vaultIds]. */
    IDENTITY_IN_VAULTS("identity_in_vaults", 409, "Identity in vaults"),

    /** The caller has accepted as many vaults as a person may (`PROTOCOL.md` §13). */
    TOO_MANY_VAULTS("too_many_vaults", 409, "Too many vaults"),

    /** The caller, or the user the request names, is deleted (`PROTOCOL.md` §5.7). */
    IDENTITY_DELETED("identity_deleted", 410, "Identity deleted"),

    /** The node was deleted or removed from the vault, for good (`PROTOCOL.md` §8.5). */
    NODE_ENDED("node_ended", 410, "Node ended"),

    /** The request body is larger than the limit. */
    PAYLOAD_TOO_LARGE("payload_too_large", 413, "Payload too large"),

    /** The body is not JSON. */
    UNSUPPORTED_MEDIA_TYPE("unsupported_media_type", 415, "Unsupported media type"),

    /** The host's request guard refused the request; see [CloakException.retryAfterSeconds]. Raised by adapters. */
    RATE_LIMITED("rate_limited", 429, "Too many requests"),

    /** The vault is busy, or the request ran out of time; nothing was applied. See [CloakException.retryAfterSeconds]. */
    BUSY("busy", 503, "Busy"),

    /** Unexpected failure. Raised by adapters for any other exception. */
    INTERNAL_ERROR("internal_error", 500, "Internal error"),
}
