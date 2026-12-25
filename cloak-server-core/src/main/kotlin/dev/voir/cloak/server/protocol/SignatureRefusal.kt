package dev.voir.cloak.server.protocol

/**
 * Why a signature or a public key is refused (`PROTOCOL.md` §2).
 *
 * @property code Reason as the test vectors name it.
 */
internal enum class SignatureRefusal(
    /** Reason as the test vectors name it. */
    val code: String,
) {
    /** Malformed blob, an `R` of small order, or the equation does not hold. */
    BAD_SIGNATURE("bad_signature"),

    /** `S` is not below the group order, or `R` is not canonical. */
    NON_CANONICAL_SIGNATURE("non_canonical_signature"),

    /** The public key is not a canonical encoding. */
    NON_CANONICAL_KEY("non_canonical_key"),

    /** The public key is a point of small order. */
    SMALL_ORDER_KEY("small_order_key"),
}
