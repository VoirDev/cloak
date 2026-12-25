package dev.voir.cloak.server.section.persistence

import dev.voir.cloak.server.section.domain.SectionRef
import kotlinx.io.bytestring.ByteString

/**
 * What a change needs to know about a stored section.
 *
 * @property ref The section.
 * @property dataVersion Its latest write's number.
 * @property writeHash Its latest write's hash, to which the next one chains.
 * @property deleted Whether its latest write is a deletion.
 * @property logSeq The log head its latest write cites; the next one cites none before it.
 */
internal data class StoredSection(
    /** The section. */
    val ref: SectionRef,
    /** Its latest write's number. */
    val dataVersion: Long,
    /** Its latest write's hash, to which the next one chains. */
    val writeHash: ByteString,
    /** Whether its latest write is a deletion. */
    val deleted: Boolean,
    /** The log head its latest write cites. */
    val logSeq: Long,
)
