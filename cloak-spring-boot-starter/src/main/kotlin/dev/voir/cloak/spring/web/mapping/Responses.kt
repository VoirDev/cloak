package dev.voir.cloak.spring.web.mapping

import dev.voir.cloak.api.models.BatchGetSectionHeadersResponse
import dev.voir.cloak.api.models.BatchGetUserKeysResponse
import dev.voir.cloak.api.models.ReceivedEnvelope
import dev.voir.cloak.api.models.VaultKeyList
import dev.voir.cloak.api.models.VaultPage
import dev.voir.cloak.server.changes.domain.ChangedVault
import dev.voir.cloak.server.identity.domain.Identity
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.KeyStatement
import dev.voir.cloak.server.identity.domain.PublicKeys
import dev.voir.cloak.server.identity.domain.UserKeys
import dev.voir.cloak.server.identity.domain.UserKeysBatch
import dev.voir.cloak.server.meta.Meta
import dev.voir.cloak.server.node.domain.NodeDeletion
import dev.voir.cloak.server.node.domain.NodeEnd
import dev.voir.cloak.server.node.domain.NodeSections
import dev.voir.cloak.server.paging.Page
import dev.voir.cloak.server.section.domain.SectionHeader
import dev.voir.cloak.server.section.domain.SectionHeaderPage
import dev.voir.cloak.server.section.domain.SectionHeadersBatch
import dev.voir.cloak.server.section.domain.SectionPage
import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.section.domain.SectionWrite
import dev.voir.cloak.server.vault.domain.CheckpointLeaf
import dev.voir.cloak.server.vault.domain.CheckpointLeafPage
import dev.voir.cloak.server.vault.domain.LogEntry
import dev.voir.cloak.server.vault.domain.Vault
import dev.voir.cloak.server.vault.domain.VaultAcceptance
import dev.voir.cloak.server.vault.domain.VaultKey
import dev.voir.cloak.server.vault.domain.VaultLogBatchItem
import dev.voir.cloak.server.vault.domain.VaultLogPage
import dev.voir.cloak.api.models.BatchGetVaultsResponse as ApiBatchGetVaultsResponse
import dev.voir.cloak.api.models.BatchGetVaultsResponseItems as ApiBatchGetVaultsResponseItems
import dev.voir.cloak.api.models.ChangedVault as ApiChangedVault
import dev.voir.cloak.api.models.CheckpointLeaf as ApiCheckpointLeaf
import dev.voir.cloak.api.models.CheckpointLeafPage as ApiCheckpointLeafPage
import dev.voir.cloak.api.models.Identity as ApiIdentity
import dev.voir.cloak.api.models.KdfParams as ApiKdfParams
import dev.voir.cloak.api.models.KeyStatement as ApiKeyStatement
import dev.voir.cloak.api.models.Limits as ApiLimits
import dev.voir.cloak.api.models.LogEntry as ApiLogEntry
import dev.voir.cloak.api.models.Meta as ApiMeta
import dev.voir.cloak.api.models.NodeDeletion as ApiNodeDeletion
import dev.voir.cloak.api.models.NodeEnd as ApiNodeEnd
import dev.voir.cloak.api.models.NodeSections as ApiNodeSections
import dev.voir.cloak.api.models.PublicKeys as ApiPublicKeys
import dev.voir.cloak.api.models.SectionHeader as ApiSectionHeader
import dev.voir.cloak.api.models.SectionHeaderPage as ApiSectionHeaderPage
import dev.voir.cloak.api.models.SectionPage as ApiSectionPage
import dev.voir.cloak.api.models.SectionRef as ApiSectionRef
import dev.voir.cloak.api.models.SectionWrite as ApiSectionWrite
import dev.voir.cloak.api.models.UserKeys as ApiUserKeys
import dev.voir.cloak.api.models.Vault as ApiVault
import dev.voir.cloak.api.models.VaultAcceptance as ApiVaultAcceptance
import dev.voir.cloak.api.models.VaultKey as ApiVaultKey
import dev.voir.cloak.api.models.VaultLogPage as ApiVaultLogPage

// Core results to generated response models.

/** Maps the server's capabilities. */
internal fun Meta.toApi(): ApiMeta =
    ApiMeta(
        apiVersion = apiVersion,
        protocolVersion = protocolVersion,
        cryptoSuites = cryptoSuites,
        blobFormats = blobFormats,
        now = Wire.instant(now),
        limits = ApiLimits(
            maxSectionBytes = limits.maxSectionBytes,
            maxRequestBytes = limits.maxRequestBytes,
            maxChangesPerRequest = limits.maxChangesPerRequest,
            maxBatchSize = limits.maxBatchSize,
            maxPageSize = limits.maxPageSize,
            maxIndexPageSize = limits.maxIndexPageSize,
            maxPageBytes = limits.maxPageBytes,
            maxMembersPerVault = limits.maxMembersPerVault,
            maxSectionsPerNode = limits.maxSectionsPerNode,
            maxSectionsPerVault = limits.maxSectionsPerVault,
            maxStoredEntriesPerVault = limits.maxStoredEntriesPerVault,
        ),
    )

/** Maps KDF parameters. */
internal fun KdfParams.toApi(): ApiKdfParams = ApiKdfParams("argon2id", Wire.text(salt), memoryKib, iterations, parallelism)

/** Maps one key version. */
internal fun PublicKeys.toApi(): ApiPublicKeys =
    ApiPublicKeys(
        userId = Wire.uuid(userId.value),
        keyVersion = keyVersion,
        cryptoSuite = cryptoSuite,
        encryptionPublicKey = Wire.text(encryptionPublicKey),
        signingPublicKey = Wire.text(signingPublicKey),
        recoverySigningPublicKey = Wire.text(recoverySigningPublicKey),
    )

/** Maps the caller's identity. */
internal fun Identity.toApi(): ApiIdentity =
    ApiIdentity(
        hostUserId = hostUserId.value,
        keys = keys.toApi(),
        kdf = kdf.toApi(),
        privateKeyBundle = Wire.text(privateKeyBundle),
        recoveryKeyBundle = Wire.text(recoveryKeyBundle),
        credentialsVersion = credentialsVersion,
        createdAt = Wire.instant(createdAt),
        updatedAt = Wire.instant(updatedAt),
    )

/** Maps a key statement. */
internal fun KeyStatement.toApi(): ApiKeyStatement =
    ApiKeyStatement(
        keys = keys.toApi(),
        previousKeysDigest = previousKeysDigest?.let(Wire::text),
        signature = Wire.text(signature),
        recoverySignature = recoverySignature?.let(Wire::text),
        createdAt = Wire.instant(createdAt),
    )

/** Maps a user's key versions. */
internal fun UserKeys.toApi(): ApiUserKeys =
    ApiUserKeys(userId = Wire.uuid(userId.value), hostUserId = hostUserId?.value, deleted = deleted, versions = versions.map { it.toApi() })

/** Maps several users' key versions. */
internal fun UserKeysBatch.toApi(): BatchGetUserKeysResponse =
    BatchGetUserKeysResponse(items.map { it.toApi() }, missingUserIds.map { Wire.uuid(it.value) })

/** Maps a vault. */
internal fun Vault.toApi(): ApiVault =
    ApiVault(
        id = Wire.uuid(id.value),
        kind = Wire.vaultKind(kind),
        accepted = accepted,
        acceptance = acceptance?.toApi(),
        addedByUserId = addedByUserId?.let { Wire.uuid(it.value) },
        unacceptedUserIds = unacceptedUserIds.map { Wire.uuid(it.value) },
        deleted = deleted,
        role = Wire.role(role),
        keyVersion = keyVersion,
        keyEnvelope = keyEnvelope?.let(Wire::text),
        envelopeUserKeyVersion = envelopeUserKeyVersion,
        logSeq = logSeq,
        logHeadHash = Wire.text(logHeadHash),
        createdByUserId = Wire.uuid(createdByUserId.value),
        createdAt = Wire.instant(createdAt),
    )

/** Maps the caller's signed acceptance of a vault. */
private fun VaultAcceptance.toApi(): ApiVaultAcceptance =
    ApiVaultAcceptance(logSeq, keyVersion, Wire.text(signature), Wire.instant(acceptedAt))

/** Maps a page of vaults. */
internal fun Page<Vault>.toVaultPage(): VaultPage = VaultPage(nextCursor = nextCursor, items = items.map { it.toApi() })

/** Maps a vault a request changed, as it is afterwards. */
internal fun ChangedVault.toApi(): ApiChangedVault = ApiChangedVault(Wire.uuid(vaultId.value), logSeq, Wire.text(logHeadHash), lastChangeSeq)

/** Maps key versions, each with what was sealed to the caller. */
internal fun List<VaultKey>.toApi(): VaultKeyList =
    VaultKeyList(
        map { key ->
            ApiVaultKey(
                version = key.version,
                previousVersion = key.previousVersion,
                previousWrappedKey = key.previousWrappedKey?.let(Wire::text),
                envelopes = key.envelopes.map { ReceivedEnvelope(it.userKeyVersion, Wire.text(it.keyEnvelope)) },
                createdAt = Wire.instant(key.createdAt),
            )
        },
    )

/** Maps a log entry. */
internal fun LogEntry.toApi(): ApiLogEntry =
    ApiLogEntry(
        seq = input.seq,
        kind = Wire.kind(input.kind),
        vaultKind = input.vaultKind?.let(Wire::vaultKind),
        subjectUserId = input.subjectUserId?.let { Wire.uuid(it.value) },
        role = input.role?.let(Wire::role),
        keyVersion = input.keyVersion,
        subjectKeys = input.subjectKeys?.let(Wire::text),
        subjectKeyVersion = input.subjectKeyVersion,
        keyCommitment = input.keyCommitment?.let(Wire::text),
        checkpoint = input.checkpoint?.let(Wire::text),
        authorKeyVersion = input.authorKeyVersion,
        signature = Wire.text(input.signature),
        confirmationSignature = input.confirmationSignature?.let(Wire::text),
        authorUserId = Wire.uuid(authorUserId.value),
        entryHash = Wire.text(entryHash),
        createdAt = Wire.instant(createdAt),
    )

/** Maps a page of the log. */
internal fun VaultLogPage.toApi(): ApiVaultLogPage = ApiVaultLogPage(items.map { it.toApi() }, headSeq)

/** Maps a checkpoint leaf. */
private fun CheckpointLeaf.toApi(): ApiCheckpointLeaf =
    ApiCheckpointLeaf(Wire.uuid(nodeId.value), sectionName.value, dataVersion, Wire.text(writeHash))

/** Maps a page of a checkpoint's leaves. */
internal fun CheckpointLeafPage.toApi(): ApiCheckpointLeafPage =
    ApiCheckpointLeafPage(nextCursor = nextCursor, checkpointSeq = checkpointSeq, size = size, leaves = leaves.map { it.toApi() })

/** Maps a stored write without its ciphertext. */
internal fun SectionHeader.toApi(): ApiSectionHeader =
    ApiSectionHeader(
        vaultId = Wire.uuid(section.vaultId.value),
        nodeId = Wire.uuid(section.nodeId.value),
        sectionName = section.sectionName.value,
        vaultKeyVersion = vaultKeyVersion,
        dataVersion = dataVersion,
        deleted = deleted,
        logSeq = logSeq,
        logHeadHash = Wire.text(logHeadHash),
        previousWriteHash = previousWriteHash?.let(Wire::text),
        writerUserId = Wire.uuid(writerUserId.value),
        writerKeyVersion = writerKeyVersion,
        ciphertextHash = ciphertextHash?.let(Wire::text),
        signature = Wire.text(signature),
        writeHash = Wire.text(writeHash),
        changeSeq = changeSeq,
        writtenAt = Wire.instant(writtenAt),
    )

/** Maps a batch read of section headers. */
internal fun SectionHeadersBatch.toApi(): BatchGetSectionHeadersResponse =
    BatchGetSectionHeadersResponse(items.map { it.toApi() }, missing.map { it.toApi() }, ended.map { it.toApi() })

/** Maps a section. */
private fun SectionRef.toApi(): ApiSectionRef = ApiSectionRef(Wire.uuid(nodeId.value), sectionName.value)

/** Maps a page of a vault's section headers. */
internal fun SectionHeaderPage.toApi(): ApiSectionHeaderPage =
    ApiSectionHeaderPage(items.map { it.toApi() }, ended.map { it.toApi() }, throughChangeSeq, lastChangeSeq)

/** Maps the end of a node. */
private fun NodeEnd.toApi(): ApiNodeEnd =
    ApiNodeEnd(nodeId = Wire.uuid(nodeId.value), changeSeq = changeSeq, deletion = deletion?.toApi(), endedAt = Wire.instant(endedAt))

/** Maps the signed deletion that ended a node. */
private fun NodeDeletion.toApi(): ApiNodeDeletion =
    ApiNodeDeletion(
        logSeq = logSeq,
        logHeadHash = Wire.text(logHeadHash),
        sectionsDigest = Wire.text(sectionsDigest),
        writerUserId = Wire.uuid(writerUserId.value),
        writerKeyVersion = writerKeyVersion,
        signature = Wire.text(signature),
    )

/** Maps the answers of a batch read of vaults. */
internal fun List<VaultLogBatchItem>.toApi(): ApiBatchGetVaultsResponse =
    ApiBatchGetVaultsResponse(map { ApiBatchGetVaultsResponseItems(Wire.uuid(it.vaultId.value), it.vault != null, it.vault?.toApi(), it.log?.toApi()) })

/** Maps a section's latest write with its ciphertext. */
internal fun SectionWrite.toApi(): ApiSectionWrite =
    ApiSectionWrite(
        vaultId = Wire.uuid(header.section.vaultId.value),
        nodeId = Wire.uuid(header.section.nodeId.value),
        sectionName = header.section.sectionName.value,
        vaultKeyVersion = header.vaultKeyVersion,
        dataVersion = header.dataVersion,
        deleted = header.deleted,
        logSeq = header.logSeq,
        logHeadHash = Wire.text(header.logHeadHash),
        previousWriteHash = header.previousWriteHash?.let(Wire::text),
        writerUserId = Wire.uuid(header.writerUserId.value),
        writerKeyVersion = header.writerKeyVersion,
        ciphertextHash = header.ciphertextHash?.let(Wire::text),
        signature = Wire.text(header.signature),
        writeHash = Wire.text(header.writeHash),
        changeSeq = header.changeSeq,
        writtenAt = Wire.instant(header.writtenAt),
        ciphertext = ciphertext?.let(Wire::text),
    )

/** Maps a page of a vault's sections. */
internal fun SectionPage.toApi(): ApiSectionPage =
    ApiSectionPage(items.map { it.toApi() }, ended.map { it.toApi() }, throughChangeSeq, lastChangeSeq)

/** Maps a page of a node. */
internal fun NodeSections.toApi(): ApiNodeSections =
    ApiNodeSections(
        nextCursor = nextCursor,
        vaultId = Wire.uuid(address.vaultId.value),
        nodeId = Wire.uuid(address.nodeId.value),
        sections = sections.map { it.toApi() },
        end = end?.toApi(),
    )
