package dev.voir.cloak.server.persistence

import dev.voir.cloak.server.observability.CloakEvents

/** Where code inside a transaction records events, reported after the transaction commits. */
internal fun interface EventRecorder {
    /**
     * Records an event.
     *
     * @param event Call on the listener.
     */
    fun record(event: (CloakEvents) -> Unit)
}
