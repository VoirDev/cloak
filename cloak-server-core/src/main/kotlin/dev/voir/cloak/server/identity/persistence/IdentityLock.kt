package dev.voir.cloak.server.identity.persistence

/** How a request locks its caller's identity row (`PROTOCOL.md` §13); nobody locks anyone else's. */
internal enum class IdentityLock {
    /** Everything the user signs: keeps their keys from being replaced or deleted meanwhile. */
    SHARED,

    /** The user changes their credentials or keys, deletes them, or creates or accepts a vault. */
    EXCLUSIVE,
}
