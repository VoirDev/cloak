package dev.voir.cloak.server.node.domain

/** What came of a node the host asked to remove. */
public enum class PurgeResult {
    /** It is removed now. */
    PURGED,

    /** It had ended before: a member deleted it, or the host removed it. */
    ALREADY_GONE,

    /** The person accepted no vault with that id that still exists, or no such node was ever there. */
    NOT_FOUND,

    /** The person is neither an admin nor the owner of the vault, or was erased and so holds no role in any. */
    NOT_ADMIN,
}
