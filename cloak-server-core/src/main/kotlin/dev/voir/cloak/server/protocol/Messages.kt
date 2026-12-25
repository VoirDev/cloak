package dev.voir.cloak.server.protocol

import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.protocol.log.LogFields
import dev.voir.cloak.server.node.domain.NodeAddress
import dev.voir.cloak.server.section.domain.SeenSection
import dev.voir.cloak.server.vault.domain.VaultId
import kotlinx.io.bytestring.ByteString

/** Canonical messages that clients sign and the server verifies (`PROTOCOL.md` §5, §7, §8, §9). */
internal object Messages {
    /** Size of every digest, commitment and checkpoint. */
    const val DIGEST_BYTES: Int = 32

    /**
     * Builds a key version's fingerprint message (§5.1).
     *
     * @param keys The key version.
     * @return Canonical message.
     */
    fun fingerprint(keys: PublicKeys): ByteString =
        Canonical()
            .label("cloak/v1/fingerprint")
            .uuid(keys.userId.value)
            .u8(keys.cryptoSuite)
            .u32(keys.keyVersion)
            .key32(keys.encryptionPublicKey)
            .key32(keys.signingPublicKey)
            .key32(keys.recoverySigningPublicKey)
            .build()

    /**
     * Digests a key version: how the vault log commits to a person's keys.
     *
     * @param keys The key version.
     * @return `SHA-256(fingerprintMessage)`.
     */
    fun keysDigest(keys: PublicKeys): ByteString = sha256(fingerprint(keys))

    /**
     * Builds a key statement's message (§5.2).
     *
     * @param keys The key version it publishes.
     * @param previousKeysDigest `keysDigest` of the version it follows; `null` for version 1.
     * @return Canonical message.
     */
    fun keyStatement(keys: PublicKeys, previousKeysDigest: ByteString?): ByteString =
        Canonical()
            .label("cloak/v1/key-statement")
            .uuid(keys.userId.value)
            .u32(keys.keyVersion)
            .digest32(keysDigest(keys))
            .digest32(previousKeysDigest)
            .build()

    /**
     * Builds the statement a new private key bundle is signed with (§5.5).
     *
     * @param userId The user.
     * @param keyVersion The current identity key version, whose signing key signs.
     * @param credentialsVersion The version the change creates.
     * @param privateKeyBundle The new bundle.
     * @param kdf Its Argon2id parameters.
     * @return Canonical message.
     */
    fun credentials(userId: UserId, keyVersion: Int, credentialsVersion: Int, privateKeyBundle: ByteString, kdf: KdfParams): ByteString =
        Canonical()
            .label("cloak/v1/credentials")
            .uuid(userId.value)
            .u32(keyVersion)
            .u32(credentialsVersion)
            .digest32(sha256(privateKeyBundle))
            .digest32(sha256(kdf.salt))
            .u32(kdf.memoryKib)
            .u32(kdf.iterations)
            .u8(kdf.parallelism)
            .build()

    /**
     * Builds the statement a key replacement is signed with (§5.6).
     *
     * @param userId The user.
     * @param keyVersion The new key version, whose signing key signs.
     * @param keysDigest `keysDigest` of the new version.
     * @param notAfter Unix seconds after which the statement is refused.
     * @return Canonical message.
     */
    fun keyReplacement(userId: UserId, keyVersion: Int, keysDigest: ByteString, notAfter: Long): ByteString =
        Canonical()
            .label("cloak/v1/key-replacement")
            .uuid(userId.value)
            .u32(keyVersion)
            .digest32(keysDigest)
            .u64(notAfter)
            .build()

    /**
     * Builds the statement a user signs to delete their own identity (§5.7).
     *
     * @param userId The user.
     * @param keyVersion The current identity key version.
     * @param credentialsVersion The current credentials version.
     * @param notAfter Unix seconds after which the statement is refused.
     * @return Canonical message.
     */
    fun identityDeletion(userId: UserId, keyVersion: Int, credentialsVersion: Int, notAfter: Long): ByteString =
        Canonical()
            .label("cloak/v1/identity-deletion")
            .uuid(userId.value)
            .u32(keyVersion)
            .u32(credentialsVersion)
            .u64(notAfter)
            .build()

    /**
     * Builds the statement a user signs to accept a vault (§9, §12.4).
     *
     * @param userId The accepting user.
     * @param keyVersion Their current identity key version, whose signing key signs.
     * @param vaultId The vault they accept.
     * @param logSeq The head of the vault's log they verified.
     * @param logHeadHash `entryHash` of that head.
     * @return Canonical message.
     */
    fun vaultAcceptance(userId: UserId, keyVersion: Int, vaultId: VaultId, logSeq: Long, logHeadHash: ByteString): ByteString =
        Canonical()
            .label("cloak/v1/vault-acceptance")
            .uuid(userId.value)
            .u32(keyVersion)
            .uuid(vaultId.value)
            .u64(logSeq)
            .digest32(logHeadHash)
            .build()

    /**
     * Builds a log entry's signed message (§7.1).
     *
     * @param fields Entry fields.
     * @return Canonical message.
     */
    fun logEntry(fields: LogFields): ByteString =
        Canonical()
            .label("cloak/v1/vault-log")
            .uuid(fields.vaultId.value)
            .u64(fields.seq)
            .digest32(fields.previousHash)
            .u8(fields.kind.protocolCode)
            .u8(fields.vaultKind?.protocolCode ?: 0)
            .uuid(fields.subjectUserId?.value)
            .u8(fields.role?.protocolCode ?: 0)
            .u32(fields.keyVersion)
            .digest32(fields.subjectKeys)
            .u32(fields.subjectKeyVersion ?: 0)
            .digest32(fields.keyCommitment)
            .digest32(fields.checkpoint)
            .uuid(fields.authorUserId.value)
            .u32(fields.authorKeyVersion)
            .build()

    /**
     * Builds a section write's signed message (§8.2).
     *
     * @param fields Write fields.
     * @return Canonical message.
     */
    fun sectionWrite(fields: SectionWriteFields): ByteString =
        Canonical()
            .label("cloak/v1/section-write")
            .uuid(fields.vaultId.value)
            .uuid(fields.nodeId.value)
            .str(fields.sectionName.value)
            .u32(fields.vaultKeyVersion)
            .u64(fields.dataVersion)
            .flag(fields.deleted)
            .u64(fields.logSeq)
            .digest32(fields.logHeadHash)
            .digest32(fields.previousWriteHash)
            .uuid(fields.writerUserId.value)
            .u32(fields.writerKeyVersion)
            .digest32(fields.ciphertextHash)
            .build()

    /**
     * Digests the live sections a node's deletion ends (§8.5).
     *
     * @param sections The sections, ascending by the bytes of their names.
     * @return `sectionsDigest`.
     */
    fun sectionsDigest(sections: List<SeenSection>): ByteString =
        sha256(
            sections.fold(Canonical()) { message, section ->
                message.str(section.sectionName.value).u64(section.dataVersion).digest32(section.writeHash)
            }.build(),
        )

    /**
     * Builds the statement that ends a node (§8.5).
     *
     * @param node The node.
     * @param fields The signed fields.
     * @return Canonical message.
     */
    fun nodeDeletion(node: NodeAddress, fields: NodeDeletionFields): ByteString =
        Canonical()
            .label("cloak/v1/node-deletion")
            .uuid(node.vaultId.value)
            .uuid(node.nodeId.value)
            .u64(fields.logSeq)
            .digest32(fields.logHeadHash)
            .digest32(fields.sectionsDigest)
            .uuid(fields.writerUserId.value)
            .u32(fields.writerKeyVersion)
            .build()
}
