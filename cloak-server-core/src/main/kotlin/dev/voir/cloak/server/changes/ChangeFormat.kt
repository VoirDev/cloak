package dev.voir.cloak.server.changes

import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.identity.IdentityRules
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.protocol.isAbsent
import dev.voir.cloak.server.section.domain.SectionWriteInput
import dev.voir.cloak.server.vault.LogEntryFormat
import dev.voir.cloak.server.vault.domain.AcceptanceSignature
import dev.voir.cloak.server.vault.domain.LogEntryInput
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.VersionEnvelope
import kotlin.uuid.Uuid
import kotlinx.io.bytestring.ByteString

/**
 * Checks the form of a request's changes, before a transaction begins: sizes, counts, order, and that
 * each change carries the entry of its kind.
 */
internal object ChangeFormat {
    /** Most vault key versions one invitation seals. */
    private const val MAX_ADDED_ENVELOPES = 10_000

    /** Entries that need nothing beside them. */
    private val ALONE = setOf(
        LogEntryKind.MEMBER_ROLE_SET,
        LogEntryKind.MEMBER_REMOVED,
        LogEntryKind.MEMBER_KEYS_REPLACED,
        LogEntryKind.OWNERSHIP_TRANSFERRED,
        LogEntryKind.VAULT_DELETED,
    )

    /**
     * Checks the changes of one vault.
     *
     * @param part The vault and its changes, as the request names them.
     * @throws dev.voir.cloak.server.error.CloakException `validation_failed`, naming the change.
     */
    fun check(part: RequestPart) {
        val changes = part.changes
        Validation.require(changes.isNotEmpty(), "/changes", "size", "Must hold at least 1 change.")
        Validation.require(
            changes.size <= Limits.MAX_CHANGES_PER_REQUEST,
            "/changes",
            "max_changes",
            "Must hold at most ${Limits.MAX_CHANGES_PER_REQUEST} changes.",
        )
        Validation.require(part.vaultId.value != Uuid.NIL, "#/path/vaultId", "absent", "The nil UUID names no vault.")
        val creates = HashMap<NodeId, Boolean>()
        part.forEach { index, change, pointer ->
            checkPlace(change, index, changes.size, "$pointer/type")
            if (change is CloakChange.WriteSection) {
                Validation.require(
                    creates.getOrPut(change.input.nodeId) { change.createsNode } == change.createsNode,
                    "$pointer/createsNode",
                    "creates_node",
                    "Must be the same on every write of the node in the request.",
                )
            }
            check(change, pointer)
        }
    }

    /** Checks that a change stands where its kind may. */
    private fun checkPlace(change: CloakChange, index: Int, count: Int, pointer: String) {
        if (change is CloakChange.CreateVault) Validation.require(index == 0, pointer, "position", "Must be the first change.")
        if (change is CloakChange.RotateVault) Validation.require(count == 1, pointer, "position", "Must be the only change.")
        if (change.appends(LogEntryKind.VAULT_DELETED)) {
            Validation.require(index == count - 1, pointer, "position", "The deletion of the vault must be the last change.")
        }
    }

    /** Checks one change. */
    private fun check(change: CloakChange, pointer: String) {
        when (change) {
            is CloakChange.CreateVault -> {
                BlobRules.envelope(change.keyEnvelope, "$pointer/keyEnvelope")
                check(change.log, setOf(LogEntryKind.VAULT_CREATED), "$pointer/log")
                check(change.acceptance, "$pointer/acceptance")
            }
            is CloakChange.AppendEntry -> check(change.log, ALONE, "$pointer/log")
            is CloakChange.AddMember -> {
                check(change.log, setOf(LogEntryKind.MEMBER_ADDED), "$pointer/log")
                Validation.size(change.keyEnvelopes, 1..MAX_ADDED_ENVELOPES, "$pointer/keyEnvelopes")
                Validation.unique(change.keyEnvelopes, "$pointer/keyEnvelopes") { it.keyVersion }
                change.keyEnvelopes.forEachIndexed { index, envelope -> check(envelope, "$pointer/keyEnvelopes/$index") }
            }
            is CloakChange.RotateVault -> check(change, pointer)
            is CloakChange.AcceptVault -> check(change.acceptance, "$pointer/acceptance")
            is CloakChange.WriteSection -> check(change.input, pointer)
            is CloakChange.DeleteNode -> check(change, pointer)
        }
    }

    /** Checks a rotation's entry, its wrap of an earlier key and its envelopes. */
    private fun check(change: CloakChange.RotateVault, pointer: String) {
        check(change.log, setOf(LogEntryKind.KEY_ROTATED), "$pointer/log")
        atLeast(0, change.throughChangeSeq, "$pointer/throughChangeSeq")
        atLeast(0, change.previousVersion.toLong(), "$pointer/previousVersion")
        Validation.require(
            change.previousVersion < change.log.keyVersion,
            "$pointer/previousVersion",
            "maximum",
            "Must be below the new key version.",
        )
        val wrapped = change.previousWrappedKey
        Validation.require(
            (wrapped == null) == (change.previousVersion == 0),
            "$pointer/previousWrappedKey",
            "previous_version",
            "Must be absent exactly when previousVersion is 0.",
        )
        if (wrapped != null) BlobRules.wrappedKey(wrapped, "$pointer/previousWrappedKey")
        Validation.size(change.envelopes, 1..Limits.MAX_MEMBERS_PER_VAULT, "$pointer/envelopes")
        Validation.unique(change.envelopes, "$pointer/envelopes") { it.userId }
        change.envelopes.forEachIndexed { index, envelope ->
            BlobRules.envelope(envelope.keyEnvelope, "$pointer/envelopes/$index/keyEnvelope")
            IdentityRules.checkKeyVersion(envelope.userKeyVersion, "$pointer/envelopes/$index/userKeyVersion")
        }
    }

    /** Checks a section write. */
    private fun check(input: SectionWriteInput, pointer: String) {
        atLeast(1, input.vaultKeyVersion.toLong(), "$pointer/vaultKeyVersion")
        atLeast(1, input.dataVersion, "$pointer/dataVersion")
        checkHead(input.logSeq, input.logHeadHash, pointer)
        input.previousWriteHash?.let { digest(it, "$pointer/previousWriteHash") }
        IdentityRules.checkKeyVersion(input.writerKeyVersion, "$pointer/writerKeyVersion")
        val ciphertext = input.ciphertext
        Validation.require(
            input.deleted == (ciphertext == null),
            "$pointer/ciphertext",
            "deletion",
            "A deletion has no ciphertext, and any other write has one.",
        )
        if (ciphertext != null) BlobRules.ciphertext(ciphertext, "$pointer/ciphertext")
        BlobRules.signature(input.signature, "$pointer/signature")
    }

    /** Checks a node's deletion. */
    private fun check(change: CloakChange.DeleteNode, pointer: String) {
        Validation.size(change.sections, 1..Limits.MAX_SECTIONS_PER_NODE, "$pointer/sections")
        val names = change.sections.map { it.sectionName.value }
        Validation.require(
            names.zipWithNext().all { (name, next) -> name < next },
            "$pointer/sections",
            "order",
            "Must name each section once, by ascending bytes of its name.",
        )
        change.sections.forEachIndexed { index, section ->
            atLeast(1, section.dataVersion, "$pointer/sections/$index/dataVersion")
            BlobRules.raw(section.writeHash, BlobRules.KEY_BYTES, "$pointer/sections/$index/writeHash")
        }
        checkHead(change.logSeq, change.logHeadHash, pointer)
        IdentityRules.checkKeyVersion(change.writerKeyVersion, "$pointer/writerKeyVersion")
        BlobRules.signature(change.signature, "$pointer/signature")
    }

    /** Checks the log head a write or a deletion cites. */
    private fun checkHead(logSeq: Long, logHeadHash: ByteString, pointer: String) {
        atLeast(1, logSeq, "$pointer/logSeq")
        BlobRules.raw(logHeadHash, BlobRules.KEY_BYTES, "$pointer/logHeadHash")
    }

    /** Checks an optional digest that is present: zeros would mean it is not. */
    private fun digest(value: ByteString, pointer: String) {
        BlobRules.raw(value, BlobRules.KEY_BYTES, pointer)
        Validation.require(!isAbsent(value), pointer, "absent", "Omit it rather than send zeros.")
    }

    /** Checks an entry and that it is of a kind its change carries. */
    private fun check(entry: LogEntryInput, kinds: Set<LogEntryKind>, pointer: String) {
        Validation.require(
            entry.kind in kinds,
            "$pointer/kind",
            "log_mismatch",
            "Must be ${kinds.joinToString(" or ") { it.code }}.",
        )
        LogEntryFormat.check(entry, pointer)
    }

    /** Checks an acceptance. */
    private fun check(acceptance: AcceptanceSignature, pointer: String) {
        atLeast(1, acceptance.logSeq, "$pointer/logSeq")
        IdentityRules.checkKeyVersion(acceptance.keyVersion, "$pointer/keyVersion")
        BlobRules.signature(acceptance.signature, "$pointer/signature")
    }

    /** Checks an envelope of one key version. */
    private fun check(envelope: VersionEnvelope, pointer: String) {
        atLeast(1, envelope.keyVersion.toLong(), "$pointer/keyVersion")
        BlobRules.envelope(envelope.keyEnvelope, "$pointer/keyEnvelope")
    }

    /** Checks a lower bound. */
    private fun atLeast(minimum: Long, value: Long, pointer: String) {
        Validation.require(value >= minimum, pointer, "minimum", "Must be at least $minimum.")
    }
}
