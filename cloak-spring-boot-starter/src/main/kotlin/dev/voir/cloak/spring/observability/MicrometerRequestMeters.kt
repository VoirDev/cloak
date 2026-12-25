package dev.voir.cloak.spring.observability

import io.micrometer.core.instrument.Counter
import io.micrometer.core.instrument.MeterRegistry
import org.springframework.beans.factory.ObjectProvider

/**
 * Reports [RequestMeters] to the host's [MeterRegistry] when it has one: `cloak.refusals`, a counter tagged
 * `code`, for every request answered with a problem.
 *
 * @property registry The host's registry, looked up per call so the order beans start in does not matter.
 */
internal class MicrometerRequestMeters(
    private val registry: ObjectProvider<MeterRegistry>,
) : RequestMeters {
    /** Counts a refusal. */
    override fun refused(code: String) {
        val meters = registry.ifAvailable ?: return
        Counter.builder("cloak.refusals").description("Cloak requests that did not succeed").tag("code", code)
            .register(meters).increment()
    }
}
