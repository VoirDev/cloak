package dev.voir.cloak.server.vault.domain

import dev.voir.cloak.server.identity.domain.UserId
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString

/**
 * A vault as the server describes it to a member. Clients trust none of it until it matches the
 * verified log.
 *
 * @property id The vault.
 * @property kind Personal or shared.
 * @property role The caller's role.
 * @property keyVersion Current vault key version.
 * @property keyEnvelope The current key sealed to the caller; `null` while there is none.
 * @property envelopeUserKeyVersion The caller's key version the envelope is sealed to; `null` with it.
 * @property logSeq `seq` of the last log entry.
 * @property logHeadHash `entryHash` of the last log entry.
 * @property createdByUserId Creator.
 * @property createdAt Creation instant.
 * @property accepted Whether the caller accepted the vault with their current keys (`PROTOCOL.md` §12.4).
 * @property acceptance The caller's latest signed acceptance in this membership (`PROTOCOL.md` §9). With
 *   [accepted] `false` it is signed with earlier keys and waits to be renewed; `null`, the vault is an
 *   invitation.
 * @property addedByUserId Who added the caller, per the log; `null` for the vault's creator.
 * @property unacceptedUserIds The members who have not accepted the vault yet, not even with keys they have
 *   replaced since. The server's word: nothing in the log says it.
 * @property deleted Whether the log ends in `vault_deleted`: only the log and member list remain.
 */
public data class Vault(
    /** The vault. */
    public val id: VaultId,
    /** Personal or shared. */
    public val kind: VaultKind,
    /** The caller's role. */
    public val role: Role,
    /** Current vault key version. */
    public val keyVersion: Int,
    /** The current key sealed to the caller. */
    public val keyEnvelope: ByteString?,
    /** The caller's key version the envelope is sealed to. */
    public val envelopeUserKeyVersion: Int?,
    /** `seq` of the last log entry. */
    public val logSeq: Long,
    /** `entryHash` of the last log entry. */
    public val logHeadHash: ByteString,
    /** Creator. */
    public val createdByUserId: UserId,
    /** Creation instant. */
    public val createdAt: Instant,
    /** Whether the caller accepted the vault with their current keys. */
    public val accepted: Boolean,
    /** The caller's latest signed acceptance. */
    public val acceptance: VaultAcceptance?,
    /** Who added the caller. */
    public val addedByUserId: UserId?,
    /** The members who never accepted. */
    public val unacceptedUserIds: List<UserId>,
    /** Whether the owner deleted the vault. */
    public val deleted: Boolean,
)
