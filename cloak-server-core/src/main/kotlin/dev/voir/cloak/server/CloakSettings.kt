package dev.voir.cloak.server

import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.observability.CloakEvents
import java.time.Duration

/**
 * How a [CloakServer] bounds a request and reports its work. Build one with [builder]; every setting
 * has a default. A statement or a request that runs out of time is rolled back and answers `busy`.
 */
public class CloakSettings private constructor(
    /** Largest request body an adapter accepts, published by `GET /meta`; at least [Limits.MIN_REQUEST_BYTES]. */
    public val maxRequestBytes: Int,
    /** Most time one database statement may take, waiting for a lock included; at most [requestTimeout]. */
    public val statementTimeout: Duration,
    /** Most time one request may take, waiting included: 1 to 60 seconds. */
    public val requestTimeout: Duration,
    /** Listener of the server's events. */
    public val events: CloakEvents,
) {
    /** Builds [CloakSettings], starting from the defaults. */
    public class Builder internal constructor() {
        /** See [CloakSettings.maxRequestBytes]. */
        private var maxRequestBytes: Int = Limits.DEFAULT_MAX_REQUEST_BYTES

        /** See [CloakSettings.statementTimeout]. */
        private var statementTimeout: Duration = DEFAULT_STATEMENT_TIMEOUT

        /** See [CloakSettings.requestTimeout]. */
        private var requestTimeout: Duration = DEFAULT_REQUEST_TIMEOUT

        /** See [CloakSettings.events]. */
        private var events: CloakEvents = CloakEvents.NONE

        /**
         * Sets [CloakSettings.maxRequestBytes].
         *
         * @param value Bytes.
         * @return This builder.
         */
        public fun maxRequestBytes(value: Int): Builder = apply { maxRequestBytes = value }

        /**
         * Sets [CloakSettings.statementTimeout].
         *
         * @param value Whole milliseconds.
         * @return This builder.
         */
        public fun statementTimeout(value: Duration): Builder = apply { statementTimeout = value }

        /**
         * Sets [CloakSettings.requestTimeout].
         *
         * @param value 1 to 60 seconds.
         * @return This builder.
         */
        public fun requestTimeout(value: Duration): Builder = apply { requestTimeout = value }

        /**
         * Sets [CloakSettings.events].
         *
         * @param value Listener; combine several with [CloakEvents.of].
         * @return This builder.
         */
        public fun events(value: CloakEvents): Builder = apply { events = value }

        /**
         * Validates and builds the settings.
         *
         * @return The settings.
         * @throws IllegalArgumentException when a value is out of range.
         */
        public fun build(): CloakSettings {
            require(maxRequestBytes >= Limits.MIN_REQUEST_BYTES) {
                "Cloak's request size limit must be at least ${Limits.MIN_REQUEST_BYTES} bytes, not $maxRequestBytes."
            }
            require(requestTimeout in MIN_REQUEST_TIMEOUT..MAX_REQUEST_TIMEOUT) {
                "Cloak's request timeout must be $MIN_REQUEST_TIMEOUT to $MAX_REQUEST_TIMEOUT, not $requestTimeout."
            }
            // PostgreSQL takes 0 as "no limit", so anything below a millisecond would turn the limit off.
            require(statementTimeout in MIN_STATEMENT_TIMEOUT..requestTimeout) {
                "Cloak's statement timeout must be at least a millisecond and at most the request timeout, $requestTimeout, not $statementTimeout."
            }
            return CloakSettings(maxRequestBytes, statementTimeout, requestTimeout, events)
        }
    }

    /** Defaults and construction. */
    public companion object {
        /** Default [statementTimeout]. */
        @JvmField
        public val DEFAULT_STATEMENT_TIMEOUT: Duration = Duration.ofSeconds(5)

        /** Default [requestTimeout]. */
        @JvmField
        public val DEFAULT_REQUEST_TIMEOUT: Duration = Duration.ofSeconds(15)

        /** Shortest statement timeout. */
        private val MIN_STATEMENT_TIMEOUT: Duration = Duration.ofMillis(1)

        /** Shortest request timeout. */
        private val MIN_REQUEST_TIMEOUT: Duration = Duration.ofSeconds(1)

        /** Longest request timeout. */
        private val MAX_REQUEST_TIMEOUT: Duration = Duration.ofSeconds(60)

        /**
         * Starts building settings from the defaults.
         *
         * @return A builder.
         */
        @JvmStatic
        public fun builder(): Builder = Builder()

        /**
         * Returns the default settings.
         *
         * @return Settings with every default.
         */
        @JvmStatic
        public fun defaults(): CloakSettings = Builder().build()
    }
}
