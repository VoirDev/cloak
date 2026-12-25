package dev.voir.cloak.server.vault.domain

import dev.voir.cloak.server.identity.domain.UserId
import kotlinx.io.bytestring.ByteString

/**
 * One signed log entry as a client sends it (`PROTOCOL.md` §7.1). The server fills in the vault,
 * the previous hash and the author, rebuilds the message and checks the signature.
 *
 * @property seq Position the entry claims.
 * @property kind Kind of entry.
 * @property subjectUserId User subject.
 * @property role Role set.
 * @property keyVersion Vault key version once the entry applies.
 * @property subjectKeys `keysDigest` of the subject's keys.
 * @property subjectKeyVersion The subject's identity key version.
 * @property keyCommitment Commitment of a new key version.
 * @property checkpoint Merkle root over the vault's latest writes.
 * @property authorKeyVersion The author's identity key version that signs.
 * @property signature The author's signature.
 * @property vaultKind Whether `vault_created` makes a personal or a shared vault.
 * @property confirmationSignature The same message signed with the author's recovery signing key.
 */
public data class LogEntryInput(
    /** Position the entry claims. */
    public val seq: Long,
    /** Kind of entry. */
    public val kind: LogEntryKind,
    /** User subject. */
    public val subjectUserId: UserId?,
    /** Role set. */
    public val role: Role?,
    /** Vault key version once the entry applies. */
    public val keyVersion: Int,
    /** Digest of the subject's keys. */
    public val subjectKeys: ByteString?,
    /** The subject's key version. */
    public val subjectKeyVersion: Int?,
    /** Commitment of a new key version. */
    public val keyCommitment: ByteString?,
    /** Merkle root over the latest writes. */
    public val checkpoint: ByteString?,
    /** The author's key version. */
    public val authorKeyVersion: Int,
    /** The author's signature. */
    public val signature: ByteString,
    /** Kind of vault created. */
    public val vaultKind: VaultKind? = null,
    /** The confirmation. */
    public val confirmationSignature: ByteString? = null,
)
