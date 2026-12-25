package dev.voir.cloak.spring

import dev.voir.cloak.server.CloakSettings
import dev.voir.cloak.server.meta.Limits
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.util.unit.DataSize
import java.time.Duration

/**
 * Settings under `cloak.*`. A wrong value fails startup before the database is touched.
 *
 * @property migrateOnStartup Whether to migrate the `cloak` schema when the application starts.
 * @property maxRequestSize Largest Cloak request body (`cloak.max-request-size`, 16MB by default), at
 *   least 2MB and below 2GB. Larger bodies answer `413`.
 * @property statementTimeout Most time one database statement may take (`cloak.statement-timeout`, 5
 *   seconds by default), at most [requestTimeout].
 * @property requestTimeout Most time one request may take, waiting included (`cloak.request-timeout`, 15
 *   seconds by default): 1 to 60 seconds. Running out answers `503 busy` with nothing applied.
 */
@ConfigurationProperties("cloak")
public data class CloakProperties(
    /** Migrate on startup. */
    public val migrateOnStartup: Boolean = true,
    /** Largest Cloak request body. */
    public val maxRequestSize: DataSize = DataSize.ofBytes(Limits.DEFAULT_MAX_REQUEST_BYTES.toLong()),
    /** Most time per database statement. */
    public val statementTimeout: Duration = CloakSettings.DEFAULT_STATEMENT_TIMEOUT,
    /** Most time per request. */
    public val requestTimeout: Duration = CloakSettings.DEFAULT_REQUEST_TIMEOUT,
)
