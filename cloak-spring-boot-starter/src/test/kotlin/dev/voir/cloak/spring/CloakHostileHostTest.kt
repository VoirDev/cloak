package dev.voir.cloak.spring

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.spring.testhost.CloakTestApplication
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.http.HttpMethod.GET
import org.springframework.http.HttpMethod.OPTIONS
import org.springframework.http.HttpMethod.POST
import org.springframework.http.ResponseEntity
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.get
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.bind.annotation.RestControllerAdvice
import org.springframework.web.servlet.config.annotation.CorsRegistry
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer
import tools.jackson.databind.json.JsonMapper
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.uuid.Uuid

/** A host that handles every exception first, and turns on Spring's own problems: Cloak's stay, and the host keeps its own. */
@SpringBootTest(
    classes = [CloakTestApplication::class, CloakHostileHostTest.HostWithAdvice::class],
    properties = ["spring.mvc.problemdetails.enabled=true"],
)
@AutoConfigureMockMvc
class CloakHostileHostTest {
    @Autowired
    private lateinit var mvc: MockMvc

    @Autowired
    private lateinit var mapper: JsonMapper

    @Autowired
    private lateinit var server: CloakServer

    @Test
    fun `the host's advice never replaces Cloak's problems, nor Cloak's handling the host's`() {
        val api = CloakApi(mvc, mapper, server)
        val alice = api.registered()

        assertEquals("unauthenticated", api.call(GET, "/identity").code)
        assertEquals("not_found", api.call(GET, "/vaults/${Uuid.random()}/log", alice).code)
        assertEquals("validation_failed", api.call(POST, "/users/keys/batch-get", alice, "{").code)
        for (id in listOf("failing-host", "refusing-host")) {
            assertEquals("internal_error", api.call(GET, "/identity", TestClient(HostUserId.of(id))).code)
        }
        assertEquals(405, api.send(GET, "/users/keys/batch-get").status)
        assertEquals("the host's", mvc.get("/host").andReturn().response.contentAsString)
    }

    @Test
    fun `a browser's preflight gets the host's CORS answer, not Cloak's 405`() {
        val api = CloakApi(mvc, mapper, server)

        val preflight = api.send(OPTIONS, "/users/keys/batch-get") {
            header("Origin", "https://app.example.com").header("Access-Control-Request-Method", "POST")
        }

        assertEquals(200 to "https://app.example.com", preflight.status to preflight.getHeader("Access-Control-Allow-Origin"))
    }

    /** The host's own endpoint, advice and CORS settings. */
    @Configuration(proxyBeanMethods = false)
    class HostWithAdvice {
        @Bean
        fun hostCors(): WebMvcConfigurer = object : WebMvcConfigurer {
            override fun addCorsMappings(registry: CorsRegistry) {
                registry.addMapping("/**").allowedOrigins("https://app.example.com").allowedMethods("*")
            }
        }

        @Bean
        fun hostAdvice(): HostAdvice = HostAdvice()

        @Bean
        fun hostController(): HostController = HostController()
    }

    /** Handles everything, before anyone else. */
    @RestControllerAdvice
    @Order(Ordered.HIGHEST_PRECEDENCE)
    class HostAdvice {
        @ExceptionHandler(Exception::class)
        fun handle(): ResponseEntity<String> = ResponseEntity.status(418).body("the host's")
    }

    /** Fails. */
    @RestController
    class HostController {
        @GetMapping("/host")
        fun fail(): String = error("The host's failure.")
    }
}
