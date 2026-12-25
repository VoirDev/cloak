package dev.voir.cloak.server.protocol.log

import dev.voir.cloak.server.protocol.Messages
import dev.voir.cloak.server.protocol.StrictEd25519
import dev.voir.cloak.server.protocol.sha256
import dev.voir.cloak.server.vault.domain.LogEntryKind
import kotlinx.io.bytestring.ByteString

/**
 * Appends entries to a vault's log by the rules every member checks (`PROTOCOL.md` §7.6 rules 1 to
 * 3), in the same order, so the server stores nothing a member would refuse; the shared test vectors
 * check that they agree. What only the server knows, such as which key versions are superseded now
 * or what a checkpoint must hold, its callers check.
 *
 * @property state The vault's state, which every accepted entry changes.
 * @property keys Key versions the server holds.
 */
internal class VaultLogReader(
    /** The vault's state. */
    private val state: LogState,
    /** Key versions the server holds. */
    private val keys: KeyDirectory,
) {
    /**
     * Applies one entry.
     *
     * @param entry The entry.
     * @return Its `entryHash`.
     * @throws LogViolation when the entry breaks a rule; the state is then of no use any more.
     */
    fun append(entry: SignedLogEntry): ByteString {
        val fields = entry.fields
        val message = LogEntryShape.messageOrNull(fields) ?: refuse(LogRefusal.MALFORMED)
        if (fields.vaultId != state.vaultId || fields.seq != state.seq + 1 || fields.previousHash != state.headHash) {
            refuse(LogRefusal.BROKEN_CHAIN)
        }
        if (state.deleted) refuse(LogRefusal.VAULT_DELETED)
        if ((fields.seq == 1L) != (fields.kind == LogEntryKind.VAULT_CREATED)) refuse(LogRefusal.INVALID_ENTRY)
        checkSigner(entry, message)
        EntryRules(state, fields, keys).check()
        return sha256(message).also { state.apply(fields, it) }
    }

    /** Checks who signed the entry, with which keys, and its confirmation (rule 2). */
    private fun checkSigner(entry: SignedLogEntry, message: ByteString) {
        val fields = entry.fields
        val membership = state.members[fields.authorUserId]
        if (fields.seq > 1 && membership == null) refuse(LogRefusal.NOT_AUTHORIZED)
        val author = keys.keys(fields.authorUserId, fields.authorKeyVersion)
        val named = if (fields.kind.bringsAuthorsKeys) fields.subjectKeys else membership?.keysDigest
        if (author == null || Messages.keysDigest(author) != named) refuse(LogRefusal.UNVERIFIED_KEYS)
        checkSignature(author.signingPublicKey, message, entry.signature)
        val confirmation = entry.confirmation
        if (fields.kind.needsConfirmation) {
            checkSignature(author.recoverySigningPublicKey, message, confirmation ?: refuse(LogRefusal.MISSING_CONFIRMATION))
        } else if (confirmation != null) {
            refuse(LogRefusal.UNEXPECTED_FIELD)
        }
    }

    /** Checks one signature strictly. */
    private fun checkSignature(publicKey: ByteString, message: ByteString, signature: ByteString) {
        val refusal = StrictEd25519.check(publicKey, message, signature) ?: return
        throw LogViolation(LogRefusal.BAD_SIGNATURE, state.seq + 1, signature = refusal)
    }

    /** Refuses the entry being read. */
    private fun refuse(refusal: LogRefusal): Nothing = throw LogViolation(refusal, state.seq + 1)
}
