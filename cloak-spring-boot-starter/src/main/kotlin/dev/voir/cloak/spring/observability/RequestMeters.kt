package dev.voir.cloak.spring.observability

/** Counts what the web layer sees and the core does not: every refusal, also before an operation started. */
internal fun interface RequestMeters {
    /**
     * Counts a request answered with a problem.
     *
     * @param code The problem's code.
     */
    fun refused(code: String)

    /** Counts nothing, for a host without Micrometer. */
    companion object {
        /** Meters that ignore everything. */
        val NONE: RequestMeters = RequestMeters {}
    }
}
