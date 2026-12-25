package dev.voir.cloak.server.section.persistence

import dev.voir.cloak.server.section.domain.SectionRef
import dev.voir.cloak.server.section.domain.SectionWrite

/**
 * Latest writes a read returned with their ciphertext, within one page's bounds.
 *
 * @property writes Whole sections in the read's order; at least one whenever [next] is set.
 * @property next The first section the read matched but left out, or `null` when it returned all.
 */
internal data class BudgetedWrites(
    /** Whole sections in the read's order. */
    val writes: List<SectionWrite>,
    /** The first section left out, or `null`. */
    val next: SectionRef?,
)
