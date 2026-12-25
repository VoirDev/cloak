package dev.voir.cloak.server.section.domain

import kotlinx.io.bytestring.ByteString

/**
 * A live section as whoever deletes its node was shown it (`PROTOCOL.md` §8.5).
 *
 * @property sectionName The section.
 * @property dataVersion Data version of its latest write.
 * @property writeHash `writeHash` of that write.
 */
public data class SeenSection(
    /** The section. */
    public val sectionName: SectionName,
    /** Data version of its latest write. */
    public val dataVersion: Long,
    /** Hash of that write. */
    public val writeHash: ByteString,
)
