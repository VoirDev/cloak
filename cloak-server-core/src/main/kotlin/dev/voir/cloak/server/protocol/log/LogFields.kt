package dev.voir.cloak.server.protocol.log

import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import kotlinx.io.bytestring.ByteString

/**
 * The fields of a vault log entry's signed message (`PROTOCOL.md` §7.1), as the server rebuilds
 * them from the request and its stored state. Absent values are `null`; a nil id, a zero digest or a
 * zero number means the same (§3), and [LogField] tells.
 *
 * @property vaultId Vault whose log the entry extends.
 * @property seq Position in the log, from 1.
 * @property previousHash `entryHash` of the previous entry; `null` for `seq` 1.
 * @property kind Kind of entry.
 * @property vaultKind Whether `vault_created` makes a personal or a shared vault.
 * @property subjectUserId User the entry is about.
 * @property role Role the entry sets.
 * @property keyVersion Vault key version once the entry applies.
 * @property subjectKeys `keysDigest` of the subject's keys.
 * @property subjectKeyVersion The subject's identity key version.
 * @property keyCommitment Commitment of the key version the entry creates.
 * @property checkpoint Merkle root over the vault's latest writes.
 * @property authorUserId Author, who signs.
 * @property authorKeyVersion The author's identity key version that signs.
 */
internal data class LogFields(
    /** Vault whose log the entry extends. */
    val vaultId: VaultId,
    /** Position in the log. */
    val seq: Long,
    /** Hash of the previous entry. */
    val previousHash: ByteString?,
    /** Kind of entry. */
    val kind: LogEntryKind,
    /** Kind of vault created. */
    val vaultKind: VaultKind? = null,
    /** User the entry is about. */
    val subjectUserId: UserId? = null,
    /** Role set. */
    val role: Role? = null,
    /** Vault key version once the entry applies. */
    val keyVersion: Int,
    /** Digest of the subject's keys. */
    val subjectKeys: ByteString? = null,
    /** The subject's key version. */
    val subjectKeyVersion: Int? = null,
    /** Commitment of a new key version. */
    val keyCommitment: ByteString? = null,
    /** Merkle root over the latest writes. */
    val checkpoint: ByteString? = null,
    /** Unix seconds until which an invitation may be accepted. */
    /** Author. */
    val authorUserId: UserId,
    /** The author's key version. */
    val authorKeyVersion: Int,
) {
    /** Whether the author is the subject. */
    val isAboutAuthor: Boolean get() = subjectUserId == authorUserId
}
