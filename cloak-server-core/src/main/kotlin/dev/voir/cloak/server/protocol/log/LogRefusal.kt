package dev.voir.cloak.server.protocol.log

/**
 * A rule of `PROTOCOL.md` §7 that a log entry can break.
 *
 * @property code The rule's name in the protocol and the test vectors.
 */
internal enum class LogRefusal(
    /** The rule's name. */
    val code: String,
) {
    /** A field is outside the range of its type, so the entry has no message. */
    MALFORMED("malformed"),

    /** The entry does not continue the chain. */
    BROKEN_CHAIN("broken_chain"),

    /** The log ended with `vault_deleted`. */
    VAULT_DELETED("vault_deleted"),

    /** The keys are not the ones the log commits, or not known. */
    UNVERIFIED_KEYS("unverified_keys"),

    /** A signature does not verify strictly; [LogViolation.signature] says why. */
    BAD_SIGNATURE("bad_signature"),

    /** The entry needs a confirmation (§7.1). */
    MISSING_CONFIRMATION("missing_confirmation"),

    /** A field its kind does not set, or one it lacks. */
    UNEXPECTED_FIELD("unexpected_field"),

    /** The entry names another vault key version than the next state has. */
    WRONG_KEY_VERSION("wrong_key_version"),

    /** The vault or the subject is not in the state the kind needs. */
    INVALID_ENTRY("invalid_entry"),

    /** The author has no right to it. */
    NOT_AUTHORIZED("not_authorized"),

    /** The vault would lose its owner. */
    NO_OWNER("no_owner"),

    /** Keys the log shows replaced come back. */
    SUPERSEDED_KEYS("superseded_keys"),
}
