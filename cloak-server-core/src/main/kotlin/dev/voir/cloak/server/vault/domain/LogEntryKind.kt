package dev.voir.cloak.server.vault.domain

/**
 * Kind of a vault log entry (`PROTOCOL.md` §7.2).
 *
 * @property code Stable value stored in the database and sent on the wire.
 * @property protocolCode Value in signed messages (`PROTOCOL.md` §3).
 */
public enum class LogEntryKind(
    /** Stable persisted and wire value; never reuse or rename one. */
    public val code: String,
    /** Value in signed messages. */
    internal val protocolCode: Int,
) {
    /** The vault was created, with its author as owner; always `seq` 1. */
    VAULT_CREATED("vault_created", 1),

    /** A person was invited: a member from then on, with a role and committed keys. */
    MEMBER_ADDED("member_added", 2),

    /** A member's role changed. */
    MEMBER_ROLE_SET("member_role_set", 3),

    /** A member was removed, or left. */
    MEMBER_REMOVED("member_removed", 4),

    /** A member moved to a new version of their identity keys. */
    MEMBER_KEYS_REPLACED("member_keys_replaced", 5),

    /** The vault key moved to its next version, with a checkpoint of what is stored. */
    KEY_ROTATED("key_rotated", 6),

    /** The owner made a member the owner, and became an admin. */
    OWNERSHIP_TRANSFERRED("ownership_transferred", 7),

    /** The owner deleted the vault; the last entry its log ever has. */
    VAULT_DELETED("vault_deleted", 8),
    ;

    /** Whether the entry carries a confirmation (`PROTOCOL.md` §7.1). */
    internal val needsConfirmation: Boolean get() = this == OWNERSHIP_TRANSFERRED

    /** Whether the entry brings its author's own keys, which then sign it. */
    internal val bringsAuthorsKeys: Boolean get() = this == VAULT_CREATED || this == MEMBER_KEYS_REPLACED

    /** Whether the entry commits its subject's keys: only those carry their rights from then on. */
    internal val commitsKeys: Boolean get() = bringsAuthorsKeys || this == MEMBER_ADDED

    /** Whether a personal vault takes the entry (`PROTOCOL.md` §7.2). */
    internal val fitsPersonalVault: Boolean
        get() = when (this) {
            VAULT_CREATED, MEMBER_KEYS_REPLACED, KEY_ROTATED, VAULT_DELETED -> true
            MEMBER_ADDED, MEMBER_ROLE_SET, MEMBER_REMOVED, OWNERSHIP_TRANSFERRED -> false
        }

    /** Lookup of kinds by persisted code. */
    public companion object {
        /**
         * Finds the kind stored under [code].
         *
         * @param code Persisted or wire value.
         * @return The matching kind.
         * @throws IllegalArgumentException When the code is unknown.
         */
        public fun fromCode(code: String): LogEntryKind =
            requireNotNull(entries.firstOrNull { it.code == code }) { "Unknown log entry kind: $code" }
    }
}
