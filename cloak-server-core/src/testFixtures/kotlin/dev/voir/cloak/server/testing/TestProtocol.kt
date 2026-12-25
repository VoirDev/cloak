package dev.voir.cloak.server.testing

import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.UpdateCredentialsCommand
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.protocol.Merkle
import dev.voir.cloak.server.protocol.Messages
import dev.voir.cloak.server.protocol.NodeDeletionFields
import dev.voir.cloak.server.protocol.SectionWriteFields
import dev.voir.cloak.server.protocol.log.LogFields
import dev.voir.cloak.server.protocol.sha256
import dev.voir.cloak.server.section.domain.SectionWriteInput
import dev.voir.cloak.server.section.domain.SeenSection
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.domain.LogEntryInput
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import kotlinx.io.bytestring.ByteString

/**
 * The protocol's messages for tests outside the core, such as the HTTP tests of an adapter: they
 * sign entries and writes like a real client without reaching the core's internals.
 */
public object TestProtocol {
    /**
     * `keysDigest` of a key version.
     *
     * @param keys The key version.
     * @return The digest the log commits.
     */
    public fun keysDigest(keys: PublicKeys): ByteString = Messages.keysDigest(keys)

    /**
     * The checkpoint over leaves in any order.
     *
     * @param leaves Latest writes.
     * @return The Merkle root.
     */
    public fun checkpoint(leaves: List<CheckpointLeaf>): ByteString = Merkle.root(leaves.sortedWith(Merkle.sectionOrder))

    /**
     * Hashes bytes, as a write's `ciphertextHash` does.
     *
     * @param bytes Bytes to hash.
     * @return SHA-256 of [bytes].
     */
    public fun sha256(bytes: ByteString): ByteString = dev.voir.cloak.server.protocol.sha256(bytes)

    /**
     * Signs one log entry as [author].
     *
     * @param author Signer.
     * @param vaultId Vault.
     * @param seq Position.
     * @param previousHash Hash of the previous entry; `null` for `seq` 1.
     * @param kind Kind.
     * @param subject Subject's key version, when the kind has a subject.
     * @param role Role set.
     * @param keyVersion Vault key version after the entry.
     * @param keyCommitment Commitment of a new key version.
     * @param checkpoint Checkpoint.
     * @param vaultKind Kind of the vault `vault_created` makes.
     * @return The entry and its `entryHash`.
     */
    public fun logEntry(
        author: TestClient,
        vaultId: VaultId,
        seq: Long,
        previousHash: ByteString?,
        kind: LogEntryKind,
        subject: PublicKeys? = null,
        role: Role? = null,
        keyVersion: Int,
        keyCommitment: ByteString? = null,
        checkpoint: ByteString? = null,
        vaultKind: VaultKind? = null,
    ): Pair<LogEntryInput, ByteString> {
        val fields = LogFields(
            vaultId = vaultId,
            seq = seq,
            previousHash = previousHash,
            kind = kind,
            vaultKind = vaultKind,
            subjectUserId = subject?.userId,
            role = role,
            keyVersion = keyVersion,
            subjectKeys = subject?.let(Messages::keysDigest),
            subjectKeyVersion = subject?.keyVersion,
            keyCommitment = keyCommitment,
            checkpoint = checkpoint,
            authorUserId = author.id,
            authorKeyVersion = author.keys.keyVersion,
        )
        val message = Messages.logEntry(fields)
        val input = LogEntryInput(
            seq = seq,
            kind = kind,
            subjectUserId = fields.subjectUserId,
            role = role,
            keyVersion = keyVersion,
            subjectKeys = fields.subjectKeys,
            subjectKeyVersion = fields.subjectKeyVersion,
            keyCommitment = keyCommitment,
            checkpoint = checkpoint,
            authorKeyVersion = fields.authorKeyVersion,
            signature = author.sign(message),
            vaultKind = vaultKind,
            confirmationSignature = if (kind.needsConfirmation) author.confirmEntry(fields) else null,
        )
        return input to sha256(message)
    }

    /**
     * Signs one section write as [writer].
     *
     * @param writer Signer.
     * @param vaultId The vault.
     * @param input The fields; its signature is replaced.
     * @return The signed write and its `writeHash`.
     */
    public fun sectionWrite(writer: TestClient, vaultId: VaultId, input: SectionWriteInput): Pair<SectionWriteInput, ByteString> {
        val message = Messages.sectionWrite(
            SectionWriteFields(
                vaultId = vaultId,
                nodeId = input.nodeId,
                sectionName = input.sectionName,
                vaultKeyVersion = input.vaultKeyVersion,
                dataVersion = input.dataVersion,
                deleted = input.deleted,
                logSeq = input.logSeq,
                logHeadHash = input.logHeadHash,
                previousWriteHash = input.previousWriteHash,
                writerUserId = writer.id,
                writerKeyVersion = input.writerKeyVersion,
                ciphertextHash = input.ciphertext?.let(::sha256),
            ),
        )
        return input.copy(signature = writer.sign(message)) to sha256(message)
    }

    /**
     * Signs the deletion of a node as [writer] (`PROTOCOL.md` §8.5).
     *
     * @param writer Signer.
     * @param vaultId The vault.
     * @param nodeId The node.
     * @param sections Its live sections by name.
     * @param logSeq The head cited.
     * @param logHeadHash `entryHash` of that head.
     * @return The change.
     */
    public fun nodeDeletion(
        writer: TestClient,
        vaultId: VaultId,
        nodeId: NodeId,
        sections: List<SeenSection>,
        logSeq: Long,
        logHeadHash: ByteString,
    ): CloakChange.DeleteNode {
        val fields = NodeDeletionFields(logSeq, logHeadHash, Messages.sectionsDigest(sections), writer.id, writer.keys.keyVersion)
        val signature = writer.sign(Messages.nodeDeletion(NodeAddress(vaultId, nodeId), fields))
        return CloakChange.DeleteNode(nodeId, sections, logSeq, logHeadHash, writer.keys.keyVersion, signature)
    }

    /**
     * Signs a credentials change from [expected] (`PROTOCOL.md` §5.5): the statement names
     * version `expected + 1` and is signed by [user]'s current keys.
     *
     * @return The command.
     */
    public fun credentialsChange(user: TestClient, expected: Int, kdf: KdfParams, privateKeyBundle: ByteString): UpdateCredentialsCommand {
        val statement = Messages.credentials(user.id, user.keys.keyVersion, expected + 1, privateKeyBundle, kdf)
        return UpdateCredentialsCommand(user.keys.keyVersion, expected, kdf, privateKeyBundle, user.sign(statement))
    }
}
