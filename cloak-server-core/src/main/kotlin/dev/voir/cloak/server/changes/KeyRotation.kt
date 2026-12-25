package dev.voir.cloak.server.changes

import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.protocol.Merkle
import dev.voir.cloak.server.section.ChangeFeed
import dev.voir.cloak.server.section.persistence.SectionRepository
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.domain.ReceivedEnvelope
import dev.voir.cloak.server.vault.persistence.VaultKeyRepository

/**
 * Renews the key of a vault (`PROTOCOL.md` §7.4), the only change of its request.
 *
 * @property session The request.
 * @property appender Appends to the logs.
 */
internal class KeyRotation(
    private val session: ChangeSession,
    private val appender: LogAppender,
) {
    /**
     * Rotates the vault key.
     *
     * @param work The vault with all its members.
     * @param change The change.
     * @param pointer JSON Pointer of it.
     */
    fun rotate(work: VaultWork, change: CloakChange.RotateVault, pointer: String) {
        val entry = appender.verify(work.state, change.log, "$pointer/log")
        val leaves = SectionRepository.liveWrites(work.id).sortedWith(Merkle.sectionOrder)
        requireFit(work, change, leaves)
        work.appended(entry, checkpointSize = leaves.size)
        work.pending.checkpoint = leaves
        val keyVersion = work.state.keyVersion
        work.pending.keys += VaultKeyRepository.NewKey(
            work.id,
            keyVersion,
            change.previousVersion,
            change.previousWrappedKey,
            checkNotNull(change.log.keyCommitment) { "The log took a key_rotated without a commitment" },
            session.now,
        )
        for (envelope in change.envelopes) {
            work.putEnvelope(envelope.userId, keyVersion, ReceivedEnvelope(envelope.userKeyVersion, envelope.keyEnvelope))
        }
        session.events.record { it.checkpointStored(leaves.size) }
    }

    /**
     * Refuses a rotation made for other members or other writes than the vault has now. The log did not
     * move, so the refusal says at once what the client has to build the next one from.
     */
    private fun requireFit(work: VaultWork, change: CloakChange.RotateVault, leaves: List<CheckpointLeaf>) {
        val misfits = misfits(work, change)
        if (misfits.isEmpty() && Merkle.root(leaves) == change.log.checkpoint) return
        throw CloakException(
            CloakErrorCode.VAULT_CHANGED,
            "The checkpoint or the envelopes do not fit the vault as it is now; build them again.",
            userIds = misfits,
            changes = ChangeFeed.headers(work.id, change.throughChangeSeq, PageRequest.MAX_INDEX_LIMIT, work.row.changeSeq),
        )
    }

    /** Whoever's envelope is missing, too many, or not sealed to their newest keys (`PROTOCOL.md` §13). */
    private fun misfits(work: VaultWork, change: CloakChange.RotateVault): List<UserId> {
        val expected = work.members.keys.mapNotNull(session::accountOf).filterNot { it.deleted }.associate { it.userId to it.keyVersion }
        val sent = change.envelopes.associate { it.userId to it.userKeyVersion }
        return (expected.keys + sent.keys).filter { expected[it] != sent[it] }.sortedBy(UserId::value)
    }
}
