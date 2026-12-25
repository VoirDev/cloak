package dev.voir.cloak.server.changes

import dev.voir.cloak.server.access.Validation
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.IdentityRules
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeDeletion
import dev.voir.cloak.server.protocol.Messages
import dev.voir.cloak.server.protocol.NodeDeletionFields
import dev.voir.cloak.server.protocol.SectionWriteFields
import dev.voir.cloak.server.protocol.sha256
import dev.voir.cloak.server.section.domain.SectionHeader
import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.section.domain.SectionWrite
import dev.voir.cloak.server.section.domain.SectionWriteInput
import dev.voir.cloak.server.section.domain.SeenSection
import dev.voir.cloak.server.section.persistence.StoredSection
import kotlinx.io.bytestring.ByteString

/**
 * Takes section writes and node deletions (`PROTOCOL.md` §8.3, §8.5, §13).
 *
 * @property session The request.
 */
internal class SectionChanges(
    private val session: ChangeSession,
) {
    /**
     * Takes one write.
     *
     * @param work Its vault.
     * @param change The write.
     * @param pointer JSON Pointer of the change.
     */
    fun write(work: VaultWork, change: CloakChange.WriteSection, pointer: String) {
        val input = change.input
        val node = work.node(input.nodeId)
        requireNode(node, change.createsNode)
        requireHead(work, input.logSeq, input.logHeadHash)
        if (input.vaultKeyVersion != work.state.keyVersion) {
            throw CloakException.vaultChanged("The vault key is at version ${work.state.keyVersion}.")
        }
        val latest = node.section(input.sectionName)
        if (input.dataVersion != (latest?.dataVersion ?: 0) + 1 || input.previousWriteHash != latest?.writeHash || input.logSeq < (latest?.logSeq ?: 0)) {
            throw CloakException.vaultChanged("Someone wrote the section since you read it.")
        }
        requireRoom(work, node, latest, input, pointer)
        val fields = fieldsOf(work, input)
        val message = Messages.sectionWrite(fields)
        IdentityRules.requireSignature(session.callerKeys.signingPublicKey, message, input.signature, "$pointer/signature")
        val header = SectionHeader(
            section = SectionRef(work.id, input.nodeId, input.sectionName),
            vaultKeyVersion = input.vaultKeyVersion,
            dataVersion = input.dataVersion,
            deleted = input.deleted,
            logSeq = input.logSeq,
            logHeadHash = input.logHeadHash,
            previousWriteHash = input.previousWriteHash,
            writerUserId = session.caller,
            writerKeyVersion = input.writerKeyVersion,
            ciphertextHash = fields.ciphertextHash,
            signature = input.signature,
            writeHash = sha256(message),
            changeSeq = work.row.changeSeq + 1,
            writtenAt = session.now,
        )
        work.putWrite(SectionWrite(header, input.ciphertext))
    }

    /**
     * Ends a node with everything it stores.
     *
     * @param work Its vault.
     * @param change The deletion.
     * @param pointer JSON Pointer of the change.
     */
    fun delete(work: VaultWork, change: CloakChange.DeleteNode, pointer: String) {
        val node = work.node(change.nodeId)
        if (node.ended) throw CloakException.nodeEnded()
        if (node.live == 0) throw CloakException.notFound("node")
        requireHead(work, change.logSeq, change.logHeadHash)
        val live = node.liveSections().map { SeenSection(it.ref.sectionName, it.dataVersion, it.writeHash) }
        if (change.sections != live) throw CloakException.vaultChanged("The node's sections are not the ones you were shown.")
        val fields = NodeDeletionFields(
            logSeq = change.logSeq,
            logHeadHash = change.logHeadHash,
            sectionsDigest = Messages.sectionsDigest(change.sections),
            writerUserId = session.caller,
            writerKeyVersion = change.writerKeyVersion,
        )
        val message = Messages.nodeDeletion(NodeAddress(work.id, change.nodeId), fields)
        IdentityRules.requireSignature(session.callerKeys.signingPublicKey, message, change.signature, "$pointer/signature")
        val deletion = NodeDeletion(
            fields.logSeq,
            fields.logHeadHash,
            fields.sectionsDigest,
            fields.writerUserId,
            fields.writerKeyVersion,
            change.signature,
        )
        work.endNode(change.nodeId, deletion, session.now)
    }

    /** Refuses a write to a node that ended, a second creation, and a write to a node nobody created (`PROTOCOL.md` §8.3). */
    private fun requireNode(node: NodeWork, creates: Boolean) {
        if (node.ended) throw CloakException.nodeEnded()
        if (creates && node.existedBefore) throw CloakException(CloakErrorCode.ALREADY_EXISTS, "A node with this id exists in the vault.")
        if (!creates && !node.existedBefore) throw CloakException.notFound("node")
    }

    /** Requires the log's head as the request leaves it so far. */
    private fun requireHead(work: VaultWork, logSeq: Long, logHeadHash: ByteString) {
        if (logSeq != work.state.seq || logHeadHash != work.state.headHash) {
            throw CloakException.vaultChanged("The vault's log is at ${work.state.seq}; verify it and cite its head.")
        }
    }

    /** Refuses a write that raises a count past a limit. One that only changes or deletes a section raises none. */
    private fun requireRoom(work: VaultWork, node: NodeWork, latest: StoredSection?, input: SectionWriteInput, pointer: String) {
        if (!input.deleted && latest?.deleted != false) {
            val ofVault = Limits.MAX_SECTIONS_PER_VAULT
            Validation.require(work.row.liveSections < ofVault, pointer, "max_sections", "The vault has $ofVault live sections already.")
            val ofNode = Limits.MAX_SECTIONS_PER_NODE
            Validation.require(node.live < ofNode, pointer, "max_node_sections", "The node has $ofNode live sections already.")
        }
        val stored = Limits.MAX_STORED_ENTRIES_PER_VAULT
        Validation.require(
            latest != null || work.row.storedEntries < stored,
            pointer,
            "max_stored_entries",
            "The vault stores $stored entries already, deleted sections and ended nodes included.",
        )
    }

    /** The fields the caller signs. */
    private fun fieldsOf(work: VaultWork, input: SectionWriteInput): SectionWriteFields =
        SectionWriteFields(
            vaultId = work.id,
            nodeId = input.nodeId,
            sectionName = input.sectionName,
            vaultKeyVersion = input.vaultKeyVersion,
            dataVersion = input.dataVersion,
            deleted = input.deleted,
            logSeq = input.logSeq,
            logHeadHash = input.logHeadHash,
            previousWriteHash = input.previousWriteHash,
            writerUserId = session.caller,
            writerKeyVersion = input.writerKeyVersion,
            ciphertextHash = input.ciphertext?.let(::sha256),
        )
}
