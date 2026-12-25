package dev.voir.cloak.server.testing

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.changes.domain.ChangedVault
import dev.voir.cloak.server.changes.domain.CloakChange
import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.section.domain.SectionName
import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.section.domain.SectionWriteInput
import dev.voir.cloak.server.section.domain.SeenSection
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.domain.LogEntryInput
import dev.voir.cloak.server.vault.domain.LogEntryKind
import dev.voir.cloak.server.vault.domain.MemberEnvelope
import dev.voir.cloak.server.vault.domain.Role
import dev.voir.cloak.server.vault.domain.Vault
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultKind
import dev.voir.cloak.server.vault.domain.VaultLogQuery
import dev.voir.cloak.server.vault.domain.VersionEnvelope
import kotlin.uuid.Uuid
import kotlinx.io.bytestring.ByteString

/**
 * One request of a user to a vault, put together as a client does: each entry and write follows the ones
 * before it in the same request. Its functions add a change; [apply] sends them.
 *
 * @property server Where the vault's head is read.
 * @property author Who signs.
 * @property vault The vault.
 */
public class TestAction(
    private val server: CloakServer,
    public val author: TestClient,
    public val vault: VaultId,
) {
    /** The changes so far. */
    public val changes: MutableList<CloakChange> = mutableListOf()

    /** The log's head as this request leaves it. */
    private var current: Head? = null

    /** The latest writes of sections as this request leaves them; `null` for one never written. */
    private val writes = HashMap<SectionRef, SeenSection?>()

    /** Nodes this request created. */
    private val created = HashSet<NodeId>()

    /** A log head with the vault's key version. */
    public data class Head(public val seq: Long, public val hash: ByteString, public val keyVersion: Int)

    /** The head, read before the first use in this request. */
    public fun head(): Head =
        current ?: view(server, author, vault).let { Head(it.logSeq, it.logHeadHash, it.keyVersion) }.also { current = it }

    /**
     * Sends the changes.
     *
     * @return The vault as they left it.
     */
    public fun apply(): ChangedVault = server.vaults.apply(author.id, vault, changes)

    /** Signs the next entry. */
    public fun entry(
        kind: LogEntryKind,
        subject: PublicKeys? = null,
        role: Role? = null,
        keyVersion: Int = head().keyVersion,
        keyCommitment: ByteString? = null,
        checkpoint: ByteString? = null,
    ): LogEntryInput {
        val head = head()
        val (input, hash) = TestProtocol.logEntry(
            author, vault, head.seq + 1, head.hash, kind, subject, role, keyVersion, keyCommitment, checkpoint,
        )
        current = Head(input.seq, hash, keyVersion)
        return input
    }

    /** Creates the vault. */
    public fun create(kind: VaultKind = VaultKind.SHARED) {
        val (log, hash) = TestProtocol.logEntry(
            author, vault, 1, null, LogEntryKind.VAULT_CREATED, author.keys, Role.OWNER, 1, TestBlobs.random(32), vaultKind = kind,
        )
        current = Head(1, hash, 1)
        changes += CloakChange.CreateVault(TestBlobs.envelope(), log, author.vaultAcceptance(vault, 1, hash))
    }

    /** Appends an entry that needs nothing beside it. */
    public fun append(log: LogEntryInput) {
        changes += CloakChange.AppendEntry(log)
    }

    /** Invites a person with the keys of [versions]. */
    public fun add(user: PublicKeys, role: Role, versions: IntRange = head().keyVersion..head().keyVersion) {
        val envelopes = versions.map { VersionEnvelope(it, TestBlobs.envelope()) }
        changes += CloakChange.AddMember(envelopes, entry(LogEntryKind.MEMBER_ADDED, user, role))
    }

    /** Accepts the vault at its head. */
    public fun accept() {
        val head = head()
        changes += CloakChange.AcceptVault(author.vaultAcceptance(vault, head.seq, head.hash))
    }

    /** Changes a role. */
    public fun setRole(user: PublicKeys, role: Role): Unit = append(entry(LogEntryKind.MEMBER_ROLE_SET, user, role))

    /** Removes a member; oneself, to leave. */
    public fun remove(user: PublicKeys): Unit = append(entry(LogEntryKind.MEMBER_REMOVED, user))

    /** Records the author's new keys. */
    public fun record(): Unit = append(entry(LogEntryKind.MEMBER_KEYS_REPLACED, author.keys))

    /** Rotates the key over a checkpoint, with an envelope for each of [recipients]. */
    public fun rotate(recipients: List<PublicKeys> = listOf(author.keys), checkpoint: ByteString = EMPTY, throughChangeSeq: Long = 0) {
        val previous = head().keyVersion
        val log = entry(LogEntryKind.KEY_ROTATED, keyVersion = previous + 1, keyCommitment = TestBlobs.random(32), checkpoint = checkpoint)
        val envelopes = recipients.map { MemberEnvelope(it.userId, it.keyVersion, TestBlobs.envelope()) }
        changes += CloakChange.RotateVault(previous, TestBlobs.wrappedKey(), envelopes, throughChangeSeq, log)
    }

    /** Hands the vault over. */
    public fun transfer(user: PublicKeys): Unit = append(entry(LogEntryKind.OWNERSHIP_TRANSFERRED, user))

    /** Deletes the vault. */
    public fun delete(): Unit = append(entry(LogEntryKind.VAULT_DELETED))

    /**
     * Creates a node with one section.
     *
     * @return Its id.
     */
    public fun createNode(node: NodeId = NodeId(Uuid.random()), name: String = "general"): NodeId {
        created += node
        write(node, name)
        return node
    }

    /**
     * Writes a section of a node, chained to its latest write.
     *
     * @param node The node.
     * @param name The section.
     * @param ciphertext The content; `null` deletes the section.
     * @param change Changes the fields before they are signed.
     * @return The write's leaf.
     */
    public fun write(
        node: NodeId,
        name: String = "general",
        ciphertext: ByteString? = TestBlobs.ciphertext(),
        change: (SectionWriteInput) -> SectionWriteInput = { it },
    ): CheckpointLeaf {
        val ref = SectionRef(vault, node, SectionName(name))
        val head = head()
        val latest = writes.getOrPut(ref) { if (node in created) null else latest(ref) }
        val draft = SectionWriteInput(
            nodeId = node,
            sectionName = ref.sectionName,
            vaultKeyVersion = head.keyVersion,
            dataVersion = (latest?.dataVersion ?: 0) + 1,
            deleted = ciphertext == null,
            logSeq = head.seq,
            logHeadHash = head.hash,
            previousWriteHash = latest?.writeHash,
            writerKeyVersion = author.keys.keyVersion,
            ciphertext = ciphertext,
            signature = TestBlobs.blob(BlobRules.SIGNATURE_BYTES),
        )
        val (input, hash) = TestProtocol.sectionWrite(author, vault, change(draft))
        writes[ref] = SeenSection(ref.sectionName, input.dataVersion, hash)
        changes += CloakChange.WriteSection(node in created, input)
        return CheckpointLeaf(node, ref.sectionName, input.dataVersion, hash)
    }

    /** The latest write of a section as the server has it. */
    private fun latest(ref: SectionRef): SeenSection? =
        server.sections.headers(author.id, vault, listOf(ref)).items.singleOrNull()?.let { SeenSection(ref.sectionName, it.dataVersion, it.writeHash) }

    /** Deletes a section of a node. */
    public fun erase(node: NodeId, name: String = "general"): CheckpointLeaf = write(node, name, ciphertext = null)

    /** Deletes a node with the live sections the server shows. */
    public fun deleteNode(node: NodeId, seen: List<SeenSection> = live(node)) {
        val head = head()
        changes += TestProtocol.nodeDeletion(author, vault, node, seen, head.seq, head.hash)
    }

    /** The live sections of a node, by name, as the server shows them. */
    public fun live(node: NodeId): List<SeenSection> =
        server.sections.headers(author.id, vault).items
            .filter { it.section.nodeId == node && !it.deleted }
            .map { SeenSection(it.section.sectionName, it.dataVersion, it.writeHash) }
            .sortedBy { it.sectionName.value }

    /** Constants and shared reads. */
    public companion object {
        /** The checkpoint of a vault without live sections. */
        public val EMPTY: ByteString = TestProtocol.checkpoint(emptyList())

        /** A vault as a user sees it; it must be visible to them. */
        public fun view(server: CloakServer, user: TestClient, vault: VaultId): Vault =
            checkNotNull(server.vaults.getMany(user.id, listOf(VaultLogQuery(vault, null))).single().vault) { "The vault is not visible" }

    }
}
