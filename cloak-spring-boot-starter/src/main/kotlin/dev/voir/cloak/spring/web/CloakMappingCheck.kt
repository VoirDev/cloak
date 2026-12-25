package dev.voir.cloak.spring.web

import dev.voir.cloak.api.models.Problem
import dev.voir.cloak.spring.web.CloakController.Companion.isCloak
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.SmartInitializingSingleton
import org.springframework.http.MediaType
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerAdapter
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping

/**
 * Fails startup when the host's Spring MVC would serve a Cloak endpoint without what protects it:
 * anywhere but under `/cloak/v1`, as a prefix the host adds to all controllers would, since the
 * request size limit guards that path only; or without the interceptor that admits requests or the
 * converter that reads them, as a `WebMvcConfigurationSupport` or a handler mapping of the host's own
 * would, since neither asks Cloak's `WebMvcConfigurer`.
 *
 * @property mappings Spring's handler mappings.
 * @property adapters Spring's handler adapters, of which the first one calls every handler.
 */
internal class CloakMappingCheck(
    private val mappings: ObjectProvider<RequestMappingHandlerMapping>,
    private val adapters: ObjectProvider<RequestMappingHandlerAdapter>,
) : SmartInitializingSingleton {
    /** Checks every mapping that serves Cloak, and how bodies are read and written. */
    override fun afterSingletonsInstantiated() {
        val serving = mappings.filter { mapping -> mapping.handlerMethods.values.any { it.isCloak } }
        requireUnderBase(serving)
        check(serving.all { mapping -> mapping.adaptedInterceptors.orEmpty().any { it is CloakRequestInterceptor } }) {
            "Cloak's endpoints are served without the interceptor that asks the CloakRequestGuard. $REMEDY"
        }
        val converters = adapters.orderedStream().findFirst().map { it.messageConverters }.orElse(emptyList())
        val json = MediaType.APPLICATION_JSON
        check(
            converters.firstOrNull { it.canRead(Problem::class.java, json) } is CloakJsonConverter &&
                converters.firstOrNull { it.canWrite(Problem::class.java, json) } is CloakJsonConverter,
        ) { "Cloak's endpoints are served without Cloak's JSON settings, or another converter comes before them. $REMEDY" }
    }

    /** Requires that they map Cloak's handlers under its path only. */
    private fun requireUnderBase(serving: List<RequestMappingHandlerMapping>) {
        val moved = serving.flatMap { it.handlerMethods.entries }
            .filter { (_, handler) -> handler.isCloak }
            .flatMap { (info, _) -> info.patternValues }
            .firstOrNull { !it.startsWith("${CloakPaths.BASE}/") }
        check(moved == null) {
            "A Cloak endpoint is mapped at $moved, outside ${CloakPaths.BASE}, where its request size limit does not reach. " +
                "Give the path prefix a predicate that leaves out the controllers in dev.voir.cloak, or move the whole " +
                "application with server.servlet.context-path or spring.mvc.servlet.path."
        }
    }

    /** What the host can do. */
    private companion object {
        /** How a host configures Spring MVC and keeps Cloak's configurer. */
        const val REMEDY =
            "Configure Spring MVC with WebMvcConfigurer beans or @EnableWebMvc, not with a WebMvcConfigurationSupport " +
                "or a RequestMappingHandlerMapping of your own, and put no message converter before Cloak's."
    }
}
