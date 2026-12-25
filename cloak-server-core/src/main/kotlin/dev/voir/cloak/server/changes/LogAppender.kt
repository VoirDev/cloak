package dev.voir.cloak.server.changes

import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.protocol.log.LogFields
import dev.voir.cloak.server.protocol.log.LogState
import dev.voir.cloak.server.protocol.log.LogViolation
import dev.voir.cloak.server.protocol.log.SignedLogEntry
import dev.voir.cloak.server.protocol.log.VaultLogReader
import dev.voir.cloak.server.vault.domain.LogEntry
import dev.voir.cloak.server.vault.domain.LogEntryInput

/**
 * Appends entries to a vault's log exactly as a member would accept them (`PROTOCOL.md` §7.6).
 *
 * @property session The request.
 */
internal class LogAppender(private val session: ChangeSession) {
    /**
     * Appends one entry, and brings the members along.
     *
     * @param work The vault.
     * @param input The entry.
     * @param pointer JSON Pointer of it.
     * @throws CloakException The refusal the contract names for what is wrong.
     */
    fun append(work: VaultWork, input: LogEntryInput, pointer: String) {
        work.appended(verify(work.state, input, pointer))
        work.followLog()
    }

    /**
     * Verifies one entry the caller signed and moves the log's state behind it.
     *
     * @param state The log.
     * @param input The entry.
     * @param pointer JSON Pointer of it.
     * @return The verified entry.
     * @throws CloakException The refusal the contract names for what is wrong.
     */
    fun verify(state: LogState, input: LogEntryInput, pointer: String): LogEntry {
        val entry = SignedLogEntry(fieldsOf(state, input), input.signature, input.confirmationSignature)
        val hash = try {
            VaultLogReader(state, session.keys).append(entry)
        } catch (violation: LogViolation) {
            throw LogRefusals.of(violation, session.account.keyVersion, pointer)
        }
        session.events.record { it.logEntryAppended(input.kind.code) }
        return LogEntry(state.vaultId, input, session.caller, hash, session.now)
    }

    /** The signed fields of an entry: what the caller sent, with the vault, its head and its author. */
    private fun fieldsOf(state: LogState, input: LogEntryInput): LogFields =
        LogFields(
            vaultId = state.vaultId,
            seq = input.seq,
            previousHash = state.headHash,
            kind = input.kind,
            vaultKind = input.vaultKind,
            subjectUserId = input.subjectUserId,
            role = input.role,
            keyVersion = input.keyVersion,
            subjectKeys = input.subjectKeys,
            subjectKeyVersion = input.subjectKeyVersion,
            keyCommitment = input.keyCommitment,
            checkpoint = input.checkpoint,
            authorUserId = session.caller,
            authorKeyVersion = input.authorKeyVersion,
        )
}
