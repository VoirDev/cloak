package dev.voir.cloak.spring.web

/**
 * A component of the host failed. It answers `500 internal_error` whatever it threw: an exception of
 * Spring's that means "bad request" elsewhere would blame the client for it here.
 *
 * @param cause What it threw.
 */
internal class HostFailure(cause: Exception) : RuntimeException("A component of the host failed", cause) {
    /** Calls the host. */
    companion object {
        /**
         * Asks a component of the host.
         *
         * @param T What it answers.
         * @param ask The question.
         * @return The answer.
         * @throws HostFailure when it throws.
         */
        inline fun <T> asking(ask: () -> T): T =
            try {
                ask()
            } catch (failure: Exception) {
                throw HostFailure(failure)
            }
    }
}
