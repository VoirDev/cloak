package dev.voir.cloak.spring

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.CloakSettings
import dev.voir.cloak.server.observability.CloakEvents
import dev.voir.cloak.server.persistence.CloakMigrations
import dev.voir.cloak.spring.auth.CloakOtherSessions
import dev.voir.cloak.spring.auth.CloakPrincipalResolver
import dev.voir.cloak.spring.guard.Admission
import dev.voir.cloak.spring.guard.CloakRequestGuard
import dev.voir.cloak.spring.observability.CloakHealthIndicator
import dev.voir.cloak.spring.observability.MicrometerCloakEvents
import dev.voir.cloak.spring.observability.MicrometerRequestMeters
import dev.voir.cloak.spring.observability.RequestMeters
import dev.voir.cloak.spring.web.Callers
import dev.voir.cloak.spring.web.ChangeController
import dev.voir.cloak.spring.web.CloakJsonConverter
import dev.voir.cloak.spring.web.CloakMappingCheck
import dev.voir.cloak.spring.web.CloakPaths
import dev.voir.cloak.spring.web.CloakRequestInterceptor
import dev.voir.cloak.spring.web.IdentityController
import dev.voir.cloak.spring.web.Problems
import dev.voir.cloak.spring.web.RequestSizeFilter
import dev.voir.cloak.spring.web.SectionController
import dev.voir.cloak.spring.web.UnknownEndpointController
import dev.voir.cloak.spring.web.VaultController
import io.micrometer.core.instrument.MeterRegistry
import javax.sql.DataSource
import kotlin.time.Instant
import kotlin.time.toKotlinInstant
import org.springframework.beans.factory.ObjectProvider
import org.springframework.boot.autoconfigure.AutoConfiguration
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.boot.health.contributor.HealthIndicator
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration
import org.springframework.boot.web.servlet.FilterRegistrationBean
import org.springframework.boot.webmvc.autoconfigure.DispatcherServletPath
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Lazy
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.http.converter.HttpMessageConverters
import org.springframework.web.servlet.config.annotation.InterceptorRegistry
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerAdapter
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping

/**
 * Serves the Cloak API under `/cloak/v1`, below the dispatcher servlet's path, in a servlet
 * application.
 *
 * The host must have a `DataSource` and declare a [CloakPrincipalResolver], a [CloakRequestGuard] and a [CloakOtherSessions];
 * startup fails without any of them. It may also declare a `java.time.Clock` and any number of
 * [CloakEvents] listeners. With Micrometer on the classpath, Cloak's events become meters in the host's
 * `MeterRegistry`; with Spring Boot's health support, a `cloak` health indicator reports whether the
 * database answers and its schema is current.
 *
 * Every Cloak request passes a size limit (`cloak.max-request-size`) before its body is read, and
 * one interceptor that resolves the caller, asks the guard and refuses deleted users.
 */
@AutoConfiguration(after = [DataSourceAutoConfiguration::class])
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@EnableConfigurationProperties(CloakProperties::class)
public class CloakAutoConfiguration {
    /**
     * Migrates the `cloak` schema (unless disabled) and creates the server.
     *
     * @param dataSource Host's database.
     * @param properties Cloak settings.
     * @param clock Host's clock, if any.
     * @param events Host's listeners of Cloak's events.
     * @return The server.
     */
    @Bean
    @ConditionalOnMissingBean
    public fun cloakServer(
        dataSource: DataSource,
        properties: CloakProperties,
        clock: ObjectProvider<java.time.Clock>,
        events: ObjectProvider<CloakEvents>,
    ): CloakServer {
        val requestBytes = properties.maxRequestSize.toBytes()
        require(requestBytes <= Int.MAX_VALUE) { "cloak.max-request-size must be below 2GB." }
        // Checked before migrating, so a wrong limit fails startup before it touches the database.
        val settings = CloakSettings.builder()
            .maxRequestBytes(requestBytes.toInt())
            .statementTimeout(properties.statementTimeout)
            .requestTimeout(properties.requestTimeout)
            .events(CloakEvents.of(events.orderedStream().toList()))
            .build()
        if (properties.migrateOnStartup) CloakMigrations.migrate(dataSource)
        val javaClock = clock.getIfAvailable { java.time.Clock.systemUTC() }
        return CloakServer(
            dataSource = dataSource,
            clock = object : kotlin.time.Clock {
                override fun now(): Instant = javaClock.instant().toKotlinInstant()
            },
            settings = settings,
        )
    }

    /**
     * Resolves callers through the host's principal resolver, and ends their other sessions through the host.
     *
     * @param resolver Host's principal resolver.
     * @param otherSessions Host's way to end a user's other sessions.
     * @return The resolver of callers.
     */
    @Bean
    internal fun cloakCallers(resolver: ObjectProvider<CloakPrincipalResolver>, otherSessions: ObjectProvider<CloakOtherSessions>): Callers =
        Callers(
            resolver.getIfAvailable()
                ?: error("Cloak needs a CloakPrincipalResolver bean that maps a request to the host's user id."),
            otherSessions.getIfAvailable()
                ?: error("Cloak needs a CloakOtherSessions bean that ends a user's other sign-ins once they replaced their keys; see docs/backend.md."),
        )

    /**
     * Asks the host's request guard, which nothing replaces.
     *
     * @param guard Host's request guard.
     * @return The admission of requests and changes.
     */
    @Bean
    internal fun cloakAdmission(guard: ObjectProvider<CloakRequestGuard>): Admission =
        Admission(
            guard.getIfAvailable()
                ?: error("Cloak needs a CloakRequestGuard bean that limits requests and changes per caller; see docs/backend.md."),
        )

    /**
     * Builds and counts problems.
     *
     * @param meters Counts refusals, when Micrometer is there.
     * @return The builder.
     */
    @Bean
    internal fun cloakProblems(meters: ObjectProvider<RequestMeters>): Problems = Problems(meters.getIfAvailable { RequestMeters.NONE })

    /**
     * The endpoints that change vaults.
     *
     * @param server Cloak operations.
     * @param callers Caller resolution.
     * @param admission The host's request guard.
     * @param problems Builds the problems.
     * @return The controller.
     */
    @Bean
    internal fun cloakChangeController(
        server: CloakServer,
        callers: Callers,
        admission: Admission,
        problems: Problems,
    ): ChangeController = ChangeController(server, callers, admission, problems)

    /**
     * Meta, identity and user endpoints.
     *
     * @param server Cloak operations.
     * @param callers Caller resolution.
     * @param problems Builds the problems.
     * @return The controller.
     */
    @Bean
    internal fun cloakIdentityController(server: CloakServer, callers: Callers, problems: Problems): IdentityController =
        IdentityController(server, callers, problems)

    /**
     * Vault, log, key and checkpoint endpoints.
     *
     * @param server Cloak operations.
     * @param callers Caller resolution.
     * @param problems Builds the problems.
     * @return The controller.
     */
    @Bean
    internal fun cloakVaultController(server: CloakServer, callers: Callers, problems: Problems): VaultController =
        VaultController(server, callers, problems)

    /**
     * Section and node endpoints.
     *
     * @param server Cloak operations.
     * @param callers Caller resolution.
     * @param problems Builds the problems.
     * @return The controller.
     */
    @Bean
    internal fun cloakSectionController(server: CloakServer, callers: Callers, problems: Problems): SectionController =
        SectionController(server, callers, problems)

    /**
     * Answers unknown paths and methods below `/cloak/v1`.
     *
     * @param mappings Spring's handler mappings.
     * @param problems Builds the problems.
     * @return The controller.
     */
    @Bean
    internal fun cloakUnknownEndpointController(
        mappings: ObjectProvider<RequestMappingHandlerMapping>,
        problems: Problems,
    ): UnknownEndpointController = UnknownEndpointController(mappings, problems)

    /**
     * Fails startup when a Cloak endpoint is served without what protects it.
     *
     * @param mappings Spring's handler mappings.
     * @param adapters Spring's handler adapters.
     * @return The check, which runs also when the host makes its beans lazily.
     */
    @Bean
    @Lazy(false)
    internal fun cloakMappingCheck(
        mappings: ObjectProvider<RequestMappingHandlerMapping>,
        adapters: ObjectProvider<RequestMappingHandlerAdapter>,
    ): CloakMappingCheck = CloakMappingCheck(mappings, adapters)

    /**
     * Registers [CloakJsonConverter] ahead of the host's converters, and the interceptor that
     * admits Cloak requests. The converter only handles Cloak's generated models, so the host's own
     * endpoints keep the host's JSON settings; the interceptor only acts on Cloak's handlers.
     *
     * @param server Cloak operations.
     * @param callers Caller resolution.
     * @param admission The host's request guard.
     * @return The MVC configurer.
     */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    internal fun cloakWebMvcConfigurer(server: CloakServer, callers: Callers, admission: Admission): WebMvcConfigurer =
        object : WebMvcConfigurer {
            override fun configureMessageConverters(builder: HttpMessageConverters.ServerBuilder) {
                builder.addCustomConverter(CloakJsonConverter())
            }

            override fun addInterceptors(registry: InterceptorRegistry) {
                registry.addInterceptor(CloakRequestInterceptor(server, callers, admission))
            }
        }

    /**
     * Refuses Cloak request bodies over the size limit before they are read.
     *
     * The filter is mapped where the dispatcher servlet serves Cloak, so under a servlet path such
     * as `spring.mvc.servlet.path=/api` it guards `/api/cloak/v1/...`.
     *
     * @param server Cloak operations, whose settings hold the limit.
     * @param problems Builds the problem.
     * @param dispatcherServletPath Where Spring Boot maps its dispatcher servlet.
     * @return The filter, on Cloak's paths only.
     */
    @Bean
    internal fun cloakRequestSizeFilter(
        server: CloakServer,
        problems: Problems,
        dispatcherServletPath: ObjectProvider<DispatcherServletPath>,
    ): FilterRegistrationBean<RequestSizeFilter> {
        val servletPath = dispatcherServletPath.getIfAvailable()
            ?: error("Cloak needs Spring Boot's DispatcherServlet registration to map its request size limit.")
        return FilterRegistrationBean(RequestSizeFilter(server.meta().limits.maxRequestBytes, problems)).apply {
            addUrlPatterns(servletPath.getRelativePath("${CloakPaths.BASE}/*"))
            order = Ordered.HIGHEST_PRECEDENCE + REQUEST_SIZE_FILTER_ORDER
        }
    }

    /** Cloak's events and refusals as Micrometer meters, when Micrometer is on the classpath. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = ["io.micrometer.core.instrument.MeterRegistry"])
    internal class CloakMetricsConfiguration {
        /**
         * Reports Cloak's events to the host's registry, when it has one.
         *
         * @param registry The host's meter registry, if any.
         * @return The listener.
         */
        @Bean
        fun cloakMicrometerEvents(registry: ObjectProvider<MeterRegistry>): CloakEvents = MicrometerCloakEvents(registry)

        /**
         * Reports refusals to the host's registry, when it has one.
         *
         * @param registry The host's meter registry, if any.
         * @return The meters.
         */
        @Bean
        fun cloakRequestMeters(registry: ObjectProvider<MeterRegistry>): RequestMeters = MicrometerRequestMeters(registry)
    }

    /** Cloak's health indicator, when Spring Boot's health support is on the classpath. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = ["org.springframework.boot.health.contributor.HealthIndicator"])
    internal class CloakHealthConfiguration {
        /**
         * The `cloak` health contributor.
         *
         * @param dataSource The host's database.
         * @return The indicator.
         */
        @Bean("cloak")
        @ConditionalOnMissingBean(name = ["cloak"])
        fun cloakHealthIndicator(dataSource: DataSource): HealthIndicator = CloakHealthIndicator(dataSource)
    }

    /** Ordering. */
    private companion object {
        /** Place of the size filter after the very first filters, such as a host's tracing filter. */
        const val REQUEST_SIZE_FILTER_ORDER = 100
    }
}
