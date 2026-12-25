package dev.voir.cloak.server.protocol.log

import kotlinx.io.bytestring.ByteString

/**
 * A log entry with its signatures, as a request carries it once the server filled in the vault, the
 * previous hash and the author.
 *
 * @property fields The signed fields.
 * @property signature The author's signature blob.
 * @property confirmation The same message signed with the author's recovery signing key
 *   (`PROTOCOL.md` §7.1), when the entry carries one.
 */
internal data class SignedLogEntry(
    /** The signed fields. */
    val fields: LogFields,
    /** The author's signature blob. */
    val signature: ByteString,
    /** The confirmation. */
    val confirmation: ByteString? = null,
)
