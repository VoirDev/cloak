package dev.voir.cloak.server.vault

import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.protocol.isAbsent
import dev.voir.cloak.server.vault.domain.LogEntryInput
import kotlin.uuid.Uuid

/**
 * Checks that a log entry has a form that can be signed, before anything is read. The signed message
 * writes an absent field as zeros or the nil UUID (`PROTOCOL.md` §3), so those values are
 * refused when sent as present: what is stored is then exactly what was signed.
 */
internal object LogEntryFormat {
    /**
     * Checks one entry.
     *
     * @param input The entry.
     * @param pointer JSON Pointer of the entry.
     */
    fun check(input: LogEntryInput, pointer: String) {
        BlobRules.signature(input.signature, "$pointer/signature")
        input.confirmationSignature?.let { BlobRules.signature(it, "$pointer/confirmationSignature") }
        val digests = listOf("subjectKeys" to input.subjectKeys, "keyCommitment" to input.keyCommitment, "checkpoint" to input.checkpoint)
        for ((name, value) in digests) {
            BlobRules.optionalKey(value, "$pointer/$name")
            present(value == null || !isAbsent(value), "$pointer/$name")
        }
        present(input.subjectUserId?.value != Uuid.NIL, "$pointer/subjectUserId")
        val numbers = listOf(
            "seq" to input.seq,
            "keyVersion" to input.keyVersion.toLong(),
            "subjectKeyVersion" to input.subjectKeyVersion?.toLong(),
            "authorKeyVersion" to input.authorKeyVersion.toLong(),
        )
        for ((name, value) in numbers) Validation.require(value == null || value >= 1, "$pointer/$name", "minimum", "Must be at least 1.")
    }

    /** Refuses a value that means "absent". */
    private fun present(condition: Boolean, pointer: String) {
        Validation.require(condition, pointer, "absent", "Omit it rather than send an empty value.")
    }
}
