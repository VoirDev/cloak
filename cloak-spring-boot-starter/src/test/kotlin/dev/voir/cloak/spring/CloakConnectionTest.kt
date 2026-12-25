package dev.voir.cloak.spring

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.testing.TestAction
import dev.voir.cloak.server.testing.TestBlobs
import dev.voir.cloak.server.testing.TestClient
import dev.voir.cloak.server.vault.domain.VaultId
import dev.voir.cloak.spring.testhost.CloakTestApplication
import jakarta.servlet.Filter
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.uuid.Uuid
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.boot.web.servlet.FilterRegistrationBean
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.Ordered

/** What only a real connection shows. */
@SpringBootTest(
    classes = [CloakTestApplication::class, CloakConnectionTest.Watched::class],
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
)
@ExtendWith(OutputCaptureExtension::class)
class CloakConnectionTest {
    @LocalServerPort
    private var port: Int = 0

    @Autowired
    private lateinit var server: CloakServer

    @Autowired
    private lateinit var watched: Watched

    @Test
    fun `a client that goes away during its answer is no failure`(output: CapturedOutput) {
        val alice = TestClient().also { server.identity.register(it.hostUserId, it.registration()) }
        val vault = VaultId(Uuid.random())
        TestAction(server, alice, vault).apply { create() }.apply()
        // More than the sockets buffer, so the server is still writing when the client is gone.
        TestAction(server, alice, vault).apply { repeat(7) { write(createNode(), "large", TestBlobs.blob(41 + 256 * 4_000)) } }.apply()

        Socket("localhost", port).use { socket ->
            val request = "GET /cloak/v1/vaults/${vault.value}/sections HTTP/1.1\r\nHost: localhost\r\nX-Test-User: ${alice.hostUserId.value}\r\n\r\n"
            socket.getOutputStream().write(request.toByteArray())
            socket.getInputStream().read(ByteArray(100))
            socket.setSoLinger(true, 0)
        }

        assertTrue(watched.served.await(20, TimeUnit.SECONDS))
        assertFalse(" ERROR " in output.all)
    }

    /** A host that notices when the request is over. */
    @Configuration(proxyBeanMethods = false)
    class Watched {
        /** Down to zero once the server is done with the request. */
        val served = CountDownLatch(1)

        @Bean
        fun watch(): FilterRegistrationBean<Filter> =
            FilterRegistrationBean(
                Filter { request, response, chain ->
                    try {
                        chain.doFilter(request, response)
                    } finally {
                        served.countDown()
                    }
                },
            ).apply { order = Ordered.HIGHEST_PRECEDENCE }
    }
}
