package dev.voir.cloak.server.section.domain

import kotlinx.io.bytestring.ByteString

/**
 * A stored write with its ciphertext.
 *
 * @property header Every signed field, and what the server added.
 * @property ciphertext The encrypted content; `null` for a deletion.
 */
public data class SectionWrite(
    /** Every signed field, and what the server added. */
    public val header: SectionHeader,
    /** The encrypted content; `null` for a deletion. */
    public val ciphertext: ByteString?,
)
