package dev.voir.cloak.spring

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.spring.testhost.CloakTestApplication
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.http.HttpMethod.GET
import org.springframework.http.HttpMethod.POST
import org.springframework.test.web.servlet.MockMvc
import tools.jackson.databind.json.JsonMapper
import kotlin.test.Test
import kotlin.test.assertEquals

/** A host that maps its dispatcher servlet below `/api`: Cloak and its admission move with it. */
@SpringBootTest(
    classes = [CloakTestApplication::class],
    properties = ["spring.mvc.servlet.path=/api", "cloak.max-request-size=2MB"],
)
@AutoConfigureMockMvc
class CloakServletPathTest {
    @Autowired
    private lateinit var mvc: MockMvc

    @Autowired
    private lateinit var mapper: JsonMapper

    @Autowired
    private lateinit var server: CloakServer

    @Test
    fun `everything works under the servlet path, its size limit and unknown paths included`() {
        val api = CloakApi(mvc, mapper, server, servletPath = "/api")
        val alice = api.registered()
        api.vault(alice)
        assertEquals(1, api.call(GET, "/vaults", alice)["items"].size())

        assertEquals("payload_too_large", api.call(POST, "/users/keys/batch-get", alice, "x".repeat(Limits.MIN_REQUEST_BYTES + 1)).code)
        assertEquals(405, api.send(GET, "/users/keys/batch-get").status)
        assertEquals(404, api.send(GET, "/nope").status)
    }
}
