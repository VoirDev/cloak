package dev.voir.cloak.spring.web.mapping

import dev.voir.cloak.api.models.BatchGetSectionHeadersRequest
import dev.voir.cloak.api.models.BatchGetUserKeysRequest
import dev.voir.cloak.api.models.BatchGetVaultsRequest
import dev.voir.cloak.api.models.DeleteIdentityRequest
import dev.voir.cloak.api.models.RegisterIdentityRequest
import dev.voir.cloak.api.models.ReplaceKeysRequest
import dev.voir.cloak.api.models.UpdateCredentialsRequest
import dev.voir.cloak.server.identity.domain.DeleteIdentityCommand
import dev.voir.cloak.server.identity.domain.KdfParams
import dev.voir.cloak.server.identity.domain.RegisterIdentityCommand
import dev.voir.cloak.server.identity.domain.ReplaceKeysCommand
import dev.voir.cloak.server.identity.domain.UpdateCredentialsCommand
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.server.node.domain.NodeId
import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.server.vault.domain.VaultLogQuery
import dev.voir.cloak.api.models.KdfParams as ApiKdfParams

// Generated request models to core commands and queries, but for the changes of vaults, which are
// in Changes.kt. Each parse names the JSON Pointer of its value.

/** Maps KDF parameters at [pointer]. */
internal fun ApiKdfParams.toCore(pointer: String): KdfParams {
    if (algorithm != "argon2id") throw Wire.invalid("$pointer/algorithm", "const", "Must be argon2id.")
    return KdfParams(Wire.bytes(salt, "$pointer/salt"), memoryKib, iterations, parallelism)
}

/** Maps a registration. */
internal fun RegisterIdentityRequest.toCommand(): RegisterIdentityCommand =
    RegisterIdentityCommand(
        cryptoSuite = cryptoSuite,
        encryptionPublicKey = Wire.bytes(encryptionPublicKey, "/encryptionPublicKey"),
        signingPublicKey = Wire.bytes(signingPublicKey, "/signingPublicKey"),
        recoverySigningPublicKey = Wire.bytes(recoverySigningPublicKey, "/recoverySigningPublicKey"),
        signature = Wire.bytes(signature, "/signature"),
        kdf = kdf.toCore("/kdf"),
        privateKeyBundle = Wire.bytes(privateKeyBundle, "/privateKeyBundle"),
        recoveryKeyBundle = Wire.bytes(recoveryKeyBundle, "/recoveryKeyBundle"),
    )

/** Maps a credentials change. */
internal fun UpdateCredentialsRequest.toCommand(): UpdateCredentialsCommand =
    UpdateCredentialsCommand(
        keyVersion = keyVersion,
        expectedCredentialsVersion = expectedCredentialsVersion,
        kdf = kdf.toCore("/kdf"),
        privateKeyBundle = Wire.bytes(privateKeyBundle, "/privateKeyBundle"),
        signature = Wire.bytes(signature, "/signature"),
    )

/** Maps a key replacement. */
internal fun ReplaceKeysRequest.toCommand(): ReplaceKeysCommand =
    ReplaceKeysCommand(
        expectedKeyVersion = expectedKeyVersion,
        encryptionPublicKey = Wire.bytes(encryptionPublicKey, "/encryptionPublicKey"),
        signingPublicKey = Wire.bytes(signingPublicKey, "/signingPublicKey"),
        recoverySigningPublicKey = Wire.bytes(recoverySigningPublicKey, "/recoverySigningPublicKey"),
        signature = Wire.bytes(signature, "/signature"),
        recoverySignature = Wire.bytes(recoverySignature, "/recoverySignature"),
        notAfter = notAfter,
        replacementSignature = Wire.bytes(replacementSignature, "/replacementSignature"),
        kdf = kdf.toCore("/kdf"),
        privateKeyBundle = Wire.bytes(privateKeyBundle, "/privateKeyBundle"),
        recoveryKeyBundle = Wire.bytes(recoveryKeyBundle, "/recoveryKeyBundle"),
    )

/** Maps the deletion of the caller's identity. */
internal fun DeleteIdentityRequest.toCommand(): DeleteIdentityCommand =
    DeleteIdentityCommand(
        keyVersion = keyVersion,
        credentialsVersion = credentialsVersion,
        notAfter = notAfter,
        signature = Wire.bytes(signature, "/signature"),
        recoverySignature = Wire.bytes(recoverySignature, "/recoverySignature"),
    )

/** Maps a batch read of users' keys. */
internal fun BatchGetUserKeysRequest.toCore(): List<UserId> = userIds.map { UserId(Wire.uuid(it)) }

/** Maps a batch read of vaults. */
internal fun BatchGetVaultsRequest.toCore(): List<VaultLogQuery> = items.map { VaultLogQuery(Wire.vault(it.vaultId), it.afterSeq) }

/** Maps a batch read of section headers of a vault. */
internal fun BatchGetSectionHeadersRequest.toCore(vaultId: VaultId): List<SectionRef> =
    sections.mapIndexed { index, section ->
        SectionRef(vaultId, NodeId(Wire.uuid(section.nodeId)), Wire.sectionName(section.sectionName, "/sections/$index/sectionName"))
    }
