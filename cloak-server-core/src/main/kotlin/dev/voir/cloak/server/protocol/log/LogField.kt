package dev.voir.cloak.server.protocol.log

import dev.voir.cloak.server.protocol.isAbsent
import dev.voir.cloak.server.vault.domain.LogEntryKind
import kotlin.uuid.Uuid

/**
 * A field of a log entry that only some kinds set (`PROTOCOL.md` §7.2).
 *
 * @property isSet Whether an entry sets the field, rather than leaving it absent in any form (§3).
 */
internal enum class LogField(
    /** Whether an entry sets the field. */
    val isSet: (LogFields) -> Boolean,
) {
    /** Personal or shared. */
    VAULT_KIND({ it.vaultKind != null }),

    /** The person the entry is about. */
    SUBJECT_USER_ID({ it.subjectUserId != null && it.subjectUserId.value != Uuid.NIL }),

    /** The role set. */
    ROLE({ it.role != null }),

    /** Digest of the subject's keys. */
    SUBJECT_KEYS({ !isAbsent(it.subjectKeys) }),

    /** The subject's key version. */
    SUBJECT_KEY_VERSION({ (it.subjectKeyVersion ?: 0) != 0 }),

    /** Commitment of a new vault key. */
    KEY_COMMITMENT({ !isAbsent(it.keyCommitment) }),

    /** Merkle root over the latest writes. */
    CHECKPOINT({ !isAbsent(it.checkpoint) }),

    ;

    /** Which kinds set which fields. */
    companion object {
        /** The subject with their keys. */
        private val SUBJECT = setOf(SUBJECT_USER_ID, SUBJECT_KEYS, SUBJECT_KEY_VERSION)

        /**
         * Tells whether an entry sets every field its kind needs and no other.
         *
         * @param entry The entry.
         * @return Whether the fields fit the kind.
         */
        fun fit(entry: LogFields): Boolean {
            val required = required(entry.kind)
            return entries.all { field -> field.isSet(entry) == (field in required) }
        }

        /** The fields every entry of a kind sets. */
        private fun required(kind: LogEntryKind): Set<LogField> = when (kind) {
            LogEntryKind.VAULT_CREATED -> SUBJECT + setOf(VAULT_KIND, ROLE, KEY_COMMITMENT)
            LogEntryKind.MEMBER_ADDED -> SUBJECT + ROLE
            LogEntryKind.MEMBER_ROLE_SET -> SUBJECT + ROLE
            LogEntryKind.MEMBER_REMOVED, LogEntryKind.MEMBER_KEYS_REPLACED, LogEntryKind.OWNERSHIP_TRANSFERRED -> SUBJECT
            LogEntryKind.KEY_ROTATED -> setOf(KEY_COMMITMENT, CHECKPOINT)
            LogEntryKind.VAULT_DELETED -> emptySet()
        }
    }
}
