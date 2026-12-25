package dev.voir.cloak.spring

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.testing.TestPostgres
import dev.voir.cloak.spring.auth.CloakOtherSessions
import dev.voir.cloak.spring.auth.CloakPrincipalResolver
import dev.voir.cloak.spring.guard.CloakRequestGuard
import dev.voir.cloak.spring.testhost.RecordingGuard
import org.springframework.boot.autoconfigure.AutoConfigurations
import org.springframework.boot.test.context.FilteredClassLoader
import org.springframework.boot.test.context.assertj.AssertableWebApplicationContext
import org.springframework.boot.test.context.runner.WebApplicationContextRunner
import org.springframework.boot.webmvc.autoconfigure.DispatcherServletAutoConfiguration
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration
import org.springframework.context.annotation.Configuration
import org.springframework.http.converter.HttpMessageConverters
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter
import org.springframework.web.servlet.config.annotation.EnableWebMvc
import org.springframework.web.servlet.config.annotation.PathMatchConfigurer
import org.springframework.web.servlet.config.annotation.WebMvcConfigurationSupport
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping
import javax.sql.DataSource
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What the auto-configuration requires from the host and what it offers in return. */
class CloakAutoConfigurationTest {
    /** A host with nothing Cloak needs. */
    private val empty = WebApplicationContextRunner()
        .withConfiguration(
            AutoConfigurations.of(DispatcherServletAutoConfiguration::class.java, WebMvcAutoConfiguration::class.java, CloakAutoConfiguration::class.java),
        )

    /** A host with a database only. */
    private val bare = empty.withBean(DataSource::class.java, { TestPostgres.freshDataSource() })

    /** A host with everything Cloak needs. */
    private val host = bare
        .withBean(CloakPrincipalResolver::class.java, { CloakPrincipalResolver { "host-user" } })
        .withBean(CloakRequestGuard::class.java, { RecordingGuard() })
        .withBean(CloakOtherSessions::class.java, { CloakOtherSessions { _, _ -> } })

    @Test
    fun `startup fails without any one of the host's three beans, also with a server of the host's own`() {
        val resolver: Host = { withBean(CloakPrincipalResolver::class.java, { CloakPrincipalResolver { "host-user" } }) }
        val guard: Host = { withBean(CloakRequestGuard::class.java, { RecordingGuard() }) }
        val sessions: Host = { withBean(CloakOtherSessions::class.java, { CloakOtherSessions { _, _ -> } }) }

        for ((present, missing) in listOf(
            listOf(guard, sessions) to "CloakPrincipalResolver",
            listOf(resolver, sessions) to "CloakRequestGuard",
            listOf(resolver, guard) to "CloakOtherSessions",
        )) {
            val incomplete = present.fold(bare) { host, add -> host.add() }
            incomplete.run { assertFailed(it, missing) }
            incomplete.withBean(CloakServer::class.java, { CloakServer(TestPostgres.freshDataSource()) }).run { assertFailed(it, missing) }
        }
    }

    @Test
    fun `startup fails without a database`() {
        empty
            .withBean(CloakPrincipalResolver::class.java, { CloakPrincipalResolver { "host-user" } })
            .withBean(CloakRequestGuard::class.java, { RecordingGuard() })
            .withBean(CloakOtherSessions::class.java, { CloakOtherSessions { _, _ -> } })
            .run { assertFailed(it, "DataSource") }
    }

    @Test
    fun `startup fails when a prefix moves Cloak's endpoints from under its size limit, also when beans are lazy`() {
        fun prefix(all: Boolean) = object : WebMvcConfigurer {
            override fun configurePathMatch(configurer: PathMatchConfigurer) {
                configurer.addPathPrefix("/api") { all || !it.packageName.startsWith("dev.voir.cloak") }
            }
        }

        host.withBean(WebMvcConfigurer::class.java, { prefix(all = true) }).run { assertFailed(it, "outside /cloak/v1") }
        host.withBean(WebMvcConfigurer::class.java, { prefix(all = true) })
            .withInitializer { it.addBeanFactoryPostProcessor(org.springframework.boot.LazyInitializationBeanFactoryPostProcessor()) }
            .run { assertFailed(it, "outside /cloak/v1") }
        host.withBean(WebMvcConfigurer::class.java, { prefix(all = false) }).run { assertNull(it.startupFailure) }
    }

    @Test
    fun `startup fails when the host's Spring MVC leaves out the guard or the JSON settings`() {
        host.withUserConfiguration(OwnSpringMvc::class.java).run { assertFailed(it, "CloakRequestGuard") }
        host.withBean("hostMapping", RequestMappingHandlerMapping::class.java, { RequestMappingHandlerMapping() })
            .run { assertFailed(it, "CloakRequestGuard") }
        host.withBean(WebMvcConfigurer::class.java, { HostJsonFirst() }).run { assertFailed(it, "JSON settings") }
        host.withUserConfiguration(EnabledSpringMvc::class.java).run { assertNull(it.startupFailure) }
    }

    @Test
    fun `a wrong setting fails startup before the schema is touched`() {
        val wrong = mapOf(
            "cloak.max-request-size=1MB" to "request size limit",
            "cloak.max-request-size=2GB" to "max-request-size",
            "cloak.statement-timeout=16s" to "statement timeout",
            "cloak.statement-timeout=0s" to "statement timeout",
            "cloak.request-timeout=61s" to "request timeout",
        )

        for ((property, message) in wrong) {
            TestPostgres.dataSource.connection.use { it.createStatement().use { sql -> sql.execute("drop schema if exists cloak cascade") } }
            host.withAllowBeanDefinitionOverriding(true)
                .withBean(DataSource::class.java, { TestPostgres.dataSource })
                .withPropertyValues(property)
                .run { assertFailed(it, message) }
            val schemas = TestPostgres.dataSource.connection.use { connection ->
                connection.createStatement().executeQuery("select count(*) from pg_namespace where nspname = 'cloak'").apply { next() }.getInt(1)
            }
            assertEquals(0, schemas, property)
        }
    }

    @Test
    fun `settings come from the properties and show in meta`() {
        host.withPropertyValues("cloak.max-request-size=11MB", "cloak.request-timeout=4s", "cloak.statement-timeout=4s").run { context ->
            assertNull(context.startupFailure)
            assertEquals(11 * 1_048_576, context.getBean(CloakServer::class.java).meta().limits.maxRequestBytes)
        }
    }

    @Test
    fun `without Micrometer or health support the host gets neither, and still starts`() {
        host.withClassLoader(FilteredClassLoader("io.micrometer.core", "org.springframework.boot.health")).run { context ->
            assertNull(context.startupFailure)
            assertFalse(context.containsBean("cloakMicrometerEvents"))
            assertFalse(context.containsBean("cloakRequestMeters"))
            assertFalse(context.containsBean("cloak"))
        }
    }

    @Test
    fun `with them the host gets Cloak's meters and health`() {
        host.run { context ->
            assertTrue(context.containsBean("cloakMicrometerEvents"))
            assertTrue(context.containsBean("cloakRequestMeters"))
            assertTrue(context.containsBean("cloak"))
        }
    }

    /** Takes Spring MVC over: Spring then asks no `WebMvcConfigurer`. */
    @Configuration(proxyBeanMethods = false)
    class OwnSpringMvc : WebMvcConfigurationSupport()

    /** Configures Spring MVC without Spring Boot, and still asks every `WebMvcConfigurer`. */
    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    class EnabledSpringMvc

    /** Puts a converter of the host's before all others. */
    class HostJsonFirst : WebMvcConfigurer {
        override fun configureMessageConverters(builder: HttpMessageConverters.ServerBuilder) {
            builder.configureMessageConvertersList { it.add(0, JacksonJsonHttpMessageConverter()) }
        }
    }

    /** Fails unless the context did not start for a reason that names [text]. */
    private fun assertFailed(context: AssertableWebApplicationContext, text: String) {
        val failure = assertNotNull(context.startupFailure)
        val messages = generateSequence<Throwable>(failure) { it.cause }.map { it.message.orEmpty() }.toList()
        assertTrue(messages.any { text in it }, "$text: $messages")
    }
}

/** Adds something to a host. */
private typealias Host = WebApplicationContextRunner.() -> WebApplicationContextRunner
