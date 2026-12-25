package dev.voir.cloak.server.meta

import dev.voir.cloak.server.paging.PageRequest
import dev.voir.cloak.server.protocol.BlobRules

/**
 * The limits an application meets, published by `GET /meta` so it can warn before one is reached.
 * `PROTOCOL.md` §13 lists every limit.
 */
public data class Limits(
    /** Largest section ciphertext. */
    public val maxSectionBytes: Int,
    /** Largest request body; never below [MIN_REQUEST_BYTES]. */
    public val maxRequestBytes: Int,
    /** Most changes one request holds. */
    public val maxChangesPerRequest: Int,
    /** Most items per batch read. */
    public val maxBatchSize: Int,
    /** Largest page. */
    public val maxPageSize: Int,
    /** Largest page of an index listing. */
    public val maxIndexPageSize: Int,
    /** Most bytes of section ciphertext one response carries. */
    public val maxPageBytes: Int,
    /** Most members of one vault, invited ones included. */
    public val maxMembersPerVault: Int,
    /** Most live sections of one node. */
    public val maxSectionsPerNode: Int,
    /** Most live sections of one vault. */
    public val maxSectionsPerVault: Int,
    /** Most entries one vault stores in its life: live sections, deleted sections and ended nodes. */
    public val maxStoredEntriesPerVault: Int,
) {
    /** The limits this server enforces. */
    public companion object {
        /** Most items per batch read. */
        internal const val MAX_BATCH_SIZE: Int = 100

        /** Most changes one request holds. */
        public const val MAX_CHANGES_PER_REQUEST: Int = 2_000

        /** Most members of one vault, invited ones included. */
        public const val MAX_MEMBERS_PER_VAULT: Int = 1_000

        /** Most live sections of one node. */
        public const val MAX_SECTIONS_PER_NODE: Int = 1_000

        /** Most live sections of one vault, and so the size of a checkpoint. */
        public const val MAX_SECTIONS_PER_VAULT: Int = 10_000

        /** Most entries one vault stores in its life: live sections, deleted sections and ended nodes. */
        public const val MAX_STORED_ENTRIES_PER_VAULT: Int = 100_000

        /** Most vaults a person may have accepted. */
        public const val MAX_ACCEPTED_VAULTS: Int = 5_000

        /** Most active invitations a person holds. */
        public const val MAX_INVITATIONS: Int = 1_000

        /** Most active invitations a person holds from one inviter. */
        public const val MAX_INVITATIONS_PER_INVITER: Int = 100

        /** Most key versions of one identity, so the chain of key statements a reader verifies stays bounded. */
        public const val MAX_KEY_VERSIONS: Int = 100

        /**
         * Most bytes of section ciphertext one response carries: whole sections up to it, always at
         * least one, so the server never loads more than this for one request.
         */
        public const val MAX_PAGE_BYTES: Int = 8 * 1_048_576

        /** Upper bound of one log entry in compact JSON, every field at its longest. */
        internal const val MAX_LOG_ENTRY_JSON_BYTES: Int = 1_200

        /** Upper bound of one member envelope of a rotation in compact JSON. */
        private const val MAX_ENVELOPE_JSON_BYTES: Int = 256

        /** Room for the other fields of a request and its JSON punctuation. */
        private const val REQUEST_OVERHEAD_BYTES: Int = 4_096

        /** Upper bound of the largest rotation: an envelope for every member. */
        private const val MAX_ROTATION_REQUEST_BYTES: Int =
            MAX_LOG_ENTRY_JSON_BYTES + MAX_MEMBERS_PER_VAULT * MAX_ENVELOPE_JSON_BYTES + REQUEST_OVERHEAD_BYTES

        /** Upper bound of one write of the largest section: its ciphertext in base64url and the header fields. */
        private const val MAX_SECTION_REQUEST_BYTES: Int = (1_048_576 + 2) / 3 * 4 + REQUEST_OVERHEAD_BYTES

        /**
         * Smallest request size limit a server may have, 2 MiB: it holds the largest rotation and one
         * write of the largest section.
         */
        public const val MIN_REQUEST_BYTES: Int = 2 * 1_048_576

        /** Request size limit when the host sets none: 16 MiB. */
        public const val DEFAULT_MAX_REQUEST_BYTES: Int = 16 * 1_048_576

        init {
            check(MAX_PAGE_BYTES >= BlobRules.MAX_CIPHERTEXT_BYTES) { "MAX_PAGE_BYTES must hold the largest section" }
            check(MAX_BATCH_SIZE * PageRequest.DEFAULT_LIMIT * MAX_LOG_ENTRY_JSON_BYTES <= MAX_PAGE_BYTES) {
                "MAX_PAGE_BYTES must hold the log entries of a batch of vaults"
            }
            check(maxOf(MAX_ROTATION_REQUEST_BYTES, MAX_SECTION_REQUEST_BYTES) <= MIN_REQUEST_BYTES) {
                "MIN_REQUEST_BYTES is below what the largest request needs"
            }
        }

        /** Smallest Argon2id memory cost in KiB. */
        internal const val MIN_KDF_MEMORY_KIB: Int = 65_536

        /** Largest Argon2id memory cost in KiB. */
        internal const val MAX_KDF_MEMORY_KIB: Int = 1_048_576

        /** Fewest Argon2id iterations. */
        internal const val MIN_KDF_ITERATIONS: Int = 2

        /** Most Argon2id iterations. */
        internal const val MAX_KDF_ITERATIONS: Int = 10
    }
}
