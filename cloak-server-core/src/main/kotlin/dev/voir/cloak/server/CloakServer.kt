package dev.voir.cloak.server

import dev.voir.cloak.server.access.AccessOperations
import dev.voir.cloak.server.identity.IdentityOperations
import dev.voir.cloak.server.identity.IdentityRules
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.meta.Meta
import dev.voir.cloak.server.node.NodeOperations
import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.persistence.CloakClock
import dev.voir.cloak.server.persistence.CloakContext
import dev.voir.cloak.server.persistence.NoSqlLog
import dev.voir.cloak.server.protocol.BlobRules
import dev.voir.cloak.server.section.SectionOperations
import dev.voir.cloak.server.vault.VaultOperations
import javax.sql.DataSource
import kotlin.time.Clock
import org.jetbrains.exposed.v1.core.DatabaseConfig
import org.jetbrains.exposed.v1.jdbc.Database

/**
 * The framework-free Cloak server: every operation of the API, grouped as the spec groups them.
 *
 * The host's adapter (the Spring Boot starter) authenticates the caller, maps HTTP to these calls and renders
 * [dev.voir.cloak.server.error.CloakException] as problem details. Each call runs in its own
 * transaction on [dataSource] and blocks the calling thread.
 *
 * The host migrates the schema with [dev.voir.cloak.server.persistence.CloakMigrations] before
 * the first call.
 *
 * Exposed never retries a Cloak transaction: a statement that failed, ran out of time or lost a
 * deadlock answers at once, so [CloakSettings] bound the time a request holds the database.
 *
 * @param dataSource The host's PostgreSQL database.
 * @param clock Source of time; inject a fixed clock in tests.
 * @param settings Request size limit, time limits and the event listener.
 */
public class CloakServer @JvmOverloads constructor(
    dataSource: DataSource,
    clock: Clock = Clock.System,
    settings: CloakSettings = CloakSettings.defaults(),
) {
    /** Shared database handle, clock and settings. */
    private val context = CloakContext(
        Database.connect(
            dataSource,
            databaseConfig = DatabaseConfig {
                defaultMaxAttempts = 1
                sqlLogger = NoSqlLog
            },
        ),
        CloakClock(clock),
        settings,
    )

    /** The caller's identity and keys, other users' keys, and the host's removal of a user. */
    public val identity: IdentityOperations = IdentityOperations(context)

    /** Changes vaults with everything in them, and reads their logs, keys and checkpoints. */
    public val vaults: VaultOperations = VaultOperations(context)

    /** Section reads. */
    public val sections: SectionOperations = SectionOperations(context)

    /** Reads nodes, and removes them for the host. */
    public val nodes: NodeOperations = NodeOperations(context)

    /** The host's own checks of who reads what. */
    public val access: AccessOperations = AccessOperations(context)

    /**
     * Returns protocol capabilities and limits; needs no authentication.
     *
     * @return This server's capabilities.
     */
    public fun meta(): Meta =
        Meta(
            apiVersion = API_VERSION,
            protocolVersion = PROTOCOL_VERSION,
            cryptoSuites = listOf(IdentityRules.CRYPTO_SUITE),
            blobFormats = BlobRules.acceptedFormats,
            limits = Limits(
                maxSectionBytes = BlobRules.MAX_CIPHERTEXT_BYTES,
                maxRequestBytes = context.settings.maxRequestBytes,
                maxChangesPerRequest = Limits.MAX_CHANGES_PER_REQUEST,
                maxBatchSize = Limits.MAX_BATCH_SIZE,
                maxPageSize = PageRequest.MAX_LIMIT,
                maxIndexPageSize = PageRequest.MAX_INDEX_LIMIT,
                maxPageBytes = Limits.MAX_PAGE_BYTES,
                maxMembersPerVault = Limits.MAX_MEMBERS_PER_VAULT,
                maxSectionsPerNode = Limits.MAX_SECTIONS_PER_NODE,
                maxSectionsPerVault = Limits.MAX_SECTIONS_PER_VAULT,
                maxStoredEntriesPerVault = Limits.MAX_STORED_ENTRIES_PER_VAULT,
            ),
            now = context.clock.now(),
        )

    /** Versions this server implements. */
    private companion object {
        /** Version of `cloak-api.v1.yaml`. */
        const val API_VERSION = "1.0.0"

        /** Version of `PROTOCOL.md`. */
        const val PROTOCOL_VERSION = 1
    }
}
