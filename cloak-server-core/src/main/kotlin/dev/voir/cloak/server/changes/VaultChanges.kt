package dev.voir.cloak.server.changes

import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.IdentityRules
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.protocol.Messages
import dev.voir.cloak.server.protocol.log.LogState
import dev.voir.cloak.server.vault.domain.AcceptanceSignature
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.ReceivedEnvelope
import dev.voir.cloak.server.vault.domain.VaultAcceptance
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.persistence.LogRepository
import dev.voir.cloak.server.vault.persistence.MemberRepository
import dev.voir.cloak.server.vault.persistence.MemberRow
import dev.voir.cloak.server.vault.persistence.VaultKeyRepository
import dev.voir.cloak.server.vault.persistence.VaultRepository
import dev.voir.cloak.server.vault.persistence.VaultRow
import kotlinx.io.bytestring.ByteString

/**
 * Creates, accepts and deletes vaults.
 *
 * @property session The request.
 * @property appender Appends to the logs.
 */
internal class VaultChanges(
    private val session: ChangeSession,
    private val appender: LogAppender,
) {
    /**
     * Creates a vault with the caller as its owner, who accepts it at once (`PROTOCOL.md` §12.3).
     *
     * @param vaultId The new vault's id.
     * @param change The change.
     * @param pointer JSON Pointer of it.
     * @return The vault, for the changes after this one.
     */
    fun create(vaultId: VaultId, change: CloakChange.CreateVault, pointer: String): VaultWork {
        requireRoomForVault()
        val state = LogState(vaultId)
        val entry = appender.verify(state, change.log, "$pointer/log")
        Validation.require(change.acceptance.logSeq == entry.input.seq, "$pointer/acceptance/logSeq", "head", "Must be 1, the new vault's head.")
        val acceptance = accepted(change.acceptance, vaultId, entry.entryHash, "$pointer/acceptance")
        val row = VaultRow(
            id = vaultId,
            kind = checkNotNull(state.vaultKind),
            keyVersion = state.keyVersion,
            logSeq = state.seq,
            logHeadHash = entry.entryHash,
            changeSeq = 0,
            liveSections = 0,
            storedEntries = 0,
            createdByUserId = session.caller,
            createdAt = session.now,
        )
        // The primary key decides between racing requests, before anything else names the vault.
        if (!VaultRepository.insert(row)) throw CloakException(CloakErrorCode.ALREADY_EXISTS, "A vault with this id exists.")
        val work = VaultWork(row, state)
        work.appended(entry)
        work.putMember(MemberRow(work.id, session.caller, state.members.getValue(session.caller), addedByUserId = null, acceptance))
        work.pending.keys +=
            VaultKeyRepository.NewKey(work.id, state.keyVersion, previousVersion = 0, null, checkNotNull(change.log.keyCommitment), session.now)
        work.putEnvelope(session.caller, state.keyVersion, ReceivedEnvelope(session.account.keyVersion, change.keyEnvelope))
        return work
    }

    /**
     * Stores the caller's acceptance unless one signed with their current keys stands (`PROTOCOL.md`
     * §12.4).
     *
     * @param work The vault.
     * @param member The caller's membership.
     * @param change The change.
     * @param pointer JSON Pointer of it.
     */
    fun accept(work: VaultWork, member: MemberRow, change: CloakChange.AcceptVault, pointer: String) {
        if (member.hasAccepted(session.account.keyVersion)) return
        if (member.acceptance == null) requireRoomForVault()
        val head = acceptableHead(work, member, change.acceptance.logSeq)
            ?: throw CloakException.invalid(
                "$pointer/acceptance/logSeq",
                "head",
                "Must be a head of the log where the vault commits your current keys, no older than the entry that made you a member.",
            )
        work.putMember(member.copy(acceptance = accepted(change.acceptance, work.id, head, "$pointer/acceptance")))
    }

    /** The hash of a head the caller may accept with their current keys, or `null`. */
    private fun acceptableHead(work: VaultWork, member: MemberRow, seq: Long): ByteString? {
        if (member.membership.userKeyVersion != session.account.keyVersion) return null
        val made = work.pending.entries.map { it.entry }
        val committedAt = made.lastOrNull { it.input.subjectUserId == session.caller && it.input.kind.commitsKeys }?.input?.seq
            ?: LogRepository.committedAt(work.id, session.caller)
        if (committedAt == null || seq < committedAt) return null
        return made.find { it.input.seq == seq && it.input.kind != LogEntryKind.VAULT_DELETED }?.entryHash ?: LogRepository.head(work.id, seq)
    }

    /**
     * Deletes a vault and leaves its log (`PROTOCOL.md` §12.3).
     *
     * @param work The vault.
     * @param change The change.
     * @param pointer JSON Pointer of it.
     */
    fun delete(work: VaultWork, change: CloakChange.AppendEntry, pointer: String) {
        appender.append(work, change.log, "$pointer/log")
        work.row = work.row.copy(deletedAt = session.now, liveSections = 0, storedEntries = 0)
    }

    /** Refuses one more vault than a person may have accepted. The caller's identity is locked, so the count holds. */
    private fun requireRoomForVault() {
        if (MemberRepository.countAccepted(session.caller) >= Limits.MAX_ACCEPTED_VAULTS) {
            throw CloakException(
                CloakErrorCode.TOO_MANY_VAULTS,
                "You have ${Limits.MAX_ACCEPTED_VAULTS} vaults already; leave or delete one first.",
            )
        }
    }

    /** Verifies the caller's acceptance of a head. */
    private fun accepted(acceptance: AcceptanceSignature, vaultId: VaultId, headHash: ByteString, pointer: String): VaultAcceptance {
        IdentityRules.requireSignature(
            session.callerKeys.signingPublicKey,
            Messages.vaultAcceptance(session.caller, acceptance.keyVersion, vaultId, acceptance.logSeq, headHash),
            acceptance.signature,
            "$pointer/signature",
        )
        return VaultAcceptance(acceptance.logSeq, acceptance.keyVersion, acceptance.signature, session.now)
    }
}
