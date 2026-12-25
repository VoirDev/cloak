package dev.voir.cloak.server.vault.domain

/**
 * Whether a vault belongs to one person or takes members (`PROTOCOL.md` §7.2); it never changes.
 *
 * @property code Stable value stored in the database and sent on the wire.
 * @property protocolCode Value in signed messages (`PROTOCOL.md` §3).
 */
public enum class VaultKind(
    /** Stable persisted and wire value; never reuse or rename one. */
    public val code: String,
    /** Value in signed messages. */
    internal val protocolCode: Int,
) {
    /** One person's own: nobody is ever added, and only its nodes can be shared into other vaults. */
    PERSONAL("personal", 1),

    /** For several people; its nodes stay in it. */
    SHARED("shared", 2),
    ;

    /** Lookup of kinds by persisted code. */
    public companion object {
        /**
         * Finds the kind stored under [code].
         *
         * @param code Persisted or wire value.
         * @return The matching kind.
         * @throws IllegalArgumentException When the code is unknown.
         */
        public fun fromCode(code: String): VaultKind =
            requireNotNull(entries.firstOrNull { it.code == code }) { "Unknown vault kind: $code" }
    }
}
