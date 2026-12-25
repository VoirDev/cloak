package dev.voir.cloak.server.protocol.log

import dev.voir.cloak.server.protocol.Messages
import kotlinx.io.bytestring.ByteString

/** Whether an entry has a canonical message at all (`PROTOCOL.md` §7.6). */
internal object LogEntryShape {
    /**
     * Builds an entry's message unless a field is outside the range of its type.
     *
     * @param fields The entry's fields.
     * @return The message, or `null` for a malformed entry.
     */
    fun messageOrNull(fields: LogFields): ByteString? {
        val digests = listOf(fields.previousHash, fields.subjectKeys, fields.keyCommitment, fields.checkpoint)
        val numbers = listOf(
            fields.seq,
            fields.keyVersion.toLong(),
            fields.authorKeyVersion.toLong(),
            fields.subjectKeyVersion?.toLong(),
        )
        val wellFormed = digests.all { it == null || it.size == Messages.DIGEST_BYTES } && numbers.all { it == null || it >= 0 }
        return if (wellFormed) Messages.logEntry(fields) else null
    }
}
