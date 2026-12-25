package dev.voir.cloak.spring.web.mapping

import dev.voir.cloak.api.models.AcceptVaultChange
import dev.voir.cloak.api.models.AddMemberChange
import dev.voir.cloak.api.models.AppendEntryChange
import dev.voir.cloak.api.models.ApplyChangesRequest
import dev.voir.cloak.api.models.Change
import dev.voir.cloak.api.models.CreateVaultChange
import dev.voir.cloak.api.models.DeleteNodeChange
import dev.voir.cloak.api.models.RotateVaultChange
import dev.voir.cloak.api.models.WriteSectionChange
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.section.domain.SectionWriteInput
import dev.voir.cloak.server.section.domain.SeenSection
import dev.voir.cloak.server.vault.domain.AcceptanceSignature
import dev.voir.cloak.server.vault.domain.LogEntryInput
import dev.voir.cloak.server.vault.domain.MemberEnvelope
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VersionEnvelope
import dev.voir.cloak.spring.web.RequestRefusal
import dev.voir.cloak.api.models.AcceptanceSignature as ApiAcceptanceSignature
import dev.voir.cloak.api.models.LogEntryInput as ApiLogEntryInput

// The changes of a vault to core changes. CloakJsonConverter's mapper already enforced required
// fields, JSON types without coercion, UUIDs and enums; these parse the strings left and name each
// JSON Pointer.

/** Counts changes by kind: the `type`, or for an `append_entry` the kind of its log entry. */
internal fun List<Change>.countByKind(): Map<String, Int> =
    groupingBy { change ->
        when (change) {
            is CreateVaultChange -> change.type.value
            is AppendEntryChange -> change.log.kind.value
            is AddMemberChange -> change.type.value
            is RotateVaultChange -> change.type.value
            is AcceptVaultChange -> change.type.value
            is WriteSectionChange -> change.type.value
            is DeleteNodeChange -> change.type.value
        }
    }.eachCount()

/** Maps the changes of a vault; a value of the wrong form names its change and the vault. */
internal fun ApplyChangesRequest.toCore(vaultId: VaultId): List<CloakChange> =
    changes.mapIndexed { index, change -> naming(index, vaultId) { change.toCore("/changes/$index") } }

/** Maps a change so that a refusal names it. */
private fun <T> naming(index: Int, vaultId: VaultId, map: () -> T): T =
    try {
        map()
    } catch (refusal: RequestRefusal) {
        throw refusal.forChange(index, vaultId)
    }

/** Maps one change at [pointer]. */
private fun Change.toCore(pointer: String): CloakChange =
    when (this) {
        is CreateVaultChange -> CloakChange.CreateVault(
            keyEnvelope = Wire.bytes(keyEnvelope, "$pointer/keyEnvelope"),
            log = log.toCore("$pointer/log"),
            acceptance = acceptance.toCore("$pointer/acceptance"),
        )
        is AppendEntryChange -> CloakChange.AppendEntry(log.toCore("$pointer/log"))
        is AddMemberChange -> CloakChange.AddMember(
            keyEnvelopes = keyEnvelopes.mapIndexed { index, envelope ->
                VersionEnvelope(envelope.keyVersion, Wire.bytes(envelope.keyEnvelope, "$pointer/keyEnvelopes/$index/keyEnvelope"))
            },
            log = log.toCore("$pointer/log"),
        )
        is RotateVaultChange -> toCore(pointer)
        is AcceptVaultChange -> CloakChange.AcceptVault(acceptance.toCore("$pointer/acceptance"))
        is WriteSectionChange -> toCore(pointer)
        is DeleteNodeChange -> toCore(pointer)
    }

/** Maps a rotation at [pointer]. */
private fun RotateVaultChange.toCore(pointer: String): CloakChange.RotateVault =
    CloakChange.RotateVault(
        previousVersion = previousVersion,
        previousWrappedKey = Wire.optionalBytes(previousWrappedKey, "$pointer/previousWrappedKey"),
        envelopes = envelopes.mapIndexed { index, envelope ->
            MemberEnvelope(
                UserId(Wire.uuid(envelope.userId)),
                envelope.userKeyVersion,
                Wire.bytes(envelope.keyEnvelope, "$pointer/envelopes/$index/keyEnvelope"),
            )
        },
        throughChangeSeq = throughChangeSeq,
        log = log.toCore("$pointer/log"),
    )

/** Maps a section write at [pointer]. */
private fun WriteSectionChange.toCore(pointer: String): CloakChange.WriteSection =
    CloakChange.WriteSection(
        createsNode = createsNode,
        input = SectionWriteInput(
            nodeId = NodeId(Wire.uuid(nodeId)),
            sectionName = Wire.sectionName(sectionName, "$pointer/sectionName"),
            vaultKeyVersion = vaultKeyVersion,
            dataVersion = dataVersion,
            deleted = deleted,
            logSeq = logSeq,
            logHeadHash = Wire.bytes(logHeadHash, "$pointer/logHeadHash"),
            previousWriteHash = Wire.optionalBytes(previousWriteHash, "$pointer/previousWriteHash"),
            writerKeyVersion = writerKeyVersion,
            ciphertext = Wire.optionalBytes(ciphertext, "$pointer/ciphertext"),
            signature = Wire.bytes(signature, "$pointer/signature"),
        ),
    )

/** Maps a node's deletion at [pointer]. */
private fun DeleteNodeChange.toCore(pointer: String): CloakChange.DeleteNode =
    CloakChange.DeleteNode(
        nodeId = NodeId(Wire.uuid(nodeId)),
        sections = sections.mapIndexed { index, section ->
            SeenSection(
                Wire.sectionName(section.sectionName, "$pointer/sections/$index/sectionName"),
                section.dataVersion,
                Wire.bytes(section.writeHash, "$pointer/sections/$index/writeHash"),
            )
        },
        logSeq = logSeq,
        logHeadHash = Wire.bytes(logHeadHash, "$pointer/logHeadHash"),
        writerKeyVersion = writerKeyVersion,
        signature = Wire.bytes(signature, "$pointer/signature"),
    )

/** Maps a log entry at [pointer]. */
private fun ApiLogEntryInput.toCore(pointer: String): LogEntryInput =
    LogEntryInput(
        seq = seq,
        kind = Wire.kind(kind),
        subjectUserId = subjectUserId?.let { UserId(Wire.uuid(it)) },
        role = role?.let(Wire::role),
        keyVersion = keyVersion,
        subjectKeys = Wire.optionalBytes(subjectKeys, "$pointer/subjectKeys"),
        subjectKeyVersion = subjectKeyVersion,
        keyCommitment = Wire.optionalBytes(keyCommitment, "$pointer/keyCommitment"),
        checkpoint = Wire.optionalBytes(checkpoint, "$pointer/checkpoint"),
        authorKeyVersion = authorKeyVersion,
        signature = Wire.bytes(signature, "$pointer/signature"),
        vaultKind = vaultKind?.let(Wire::vaultKind),
        confirmationSignature = Wire.optionalBytes(confirmationSignature, "$pointer/confirmationSignature"),
    )

/** Maps a signed acceptance at [pointer]. */
private fun ApiAcceptanceSignature.toCore(pointer: String): AcceptanceSignature =
    AcceptanceSignature(logSeq, keyVersion, Wire.bytes(signature, "$pointer/signature"))
