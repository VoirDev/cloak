package dev.voir.cloak.server.persistence

import dev.voir.cloak.server.CloakFixture
import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.CloakSettings
import dev.voir.cloak.server.assertCloakError
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.meta.Limits
import dev.voir.cloak.server.observability.CloakEvents
import dev.voir.cloak.server.testing.TestClient
import org.jetbrains.exposed.v1.core.statements.StatementType
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.transactions.TransactionManager
import org.postgresql.ds.PGSimpleDataSource
import java.io.PrintWriter
import java.sql.Connection
import java.sql.SQLException
import java.time.Duration
import java.util.Collections
import java.util.logging.Logger
import javax.sql.DataSource
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Clock

/** What every operation shares: isolation, database time limits, settings and events. */
class CloakContextTest {
    @Test
    fun `a request that waits too long for a lock answers busy, and nothing is applied`() {
        val cloak = CloakFixture(CloakSettings.builder().statementTimeout(Duration.ofMillis(200)).build())
        val alice = cloak.user()

        holdingIdentity(cloak, alice) {
            assertCloakError(CloakErrorCode.BUSY) {
                cloak.server.identity.updateCredentials(alice.id, cloak.credentialsChange(alice, expected = 1))
            }
        }

        assertEquals(1, cloak.server.identity.get(alice.id).credentialsVersion)
    }

    @Test
    fun `a statement gets no more than what is left of the request's time`() {
        val settings = CloakSettings.builder().requestTimeout(Duration.ofSeconds(2)).statementTimeout(Duration.ofSeconds(2)).build()
        val context = CloakContext(Database.connect(CloakFixture().dataSource), CloakClock(Clock.System), settings)
        val start = System.nanoTime()

        assertCloakError(CloakErrorCode.BUSY) { context.operation("test") { withoutCaller { listOf(1.5, 10.0).forEach(::sleep) } } }

        // The second statement would run for 2 s on its own; JDBC gives it the rest, rounded up to 1 s.
        assertTrue(Duration.ofNanos(System.nanoTime() - start) < Duration.ofMillis(3_200))
    }

    @Test
    fun `a request that ran out of time begins no other statement`() {
        val settings = CloakSettings.builder().requestTimeout(Duration.ofSeconds(1)).statementTimeout(Duration.ofSeconds(1)).build()
        val context = CloakContext(Database.connect(CloakFixture().dataSource), CloakClock(Clock.System), settings)
        val start = System.nanoTime()

        assertCloakError(CloakErrorCode.BUSY) { context.operation("test") { withoutCaller { repeat(20) { sleep(0.3) } } } }

        assertTrue(Duration.ofNanos(System.nanoTime() - start) < Duration.ofSeconds(2))
    }

    @Test
    fun `transactions run at read committed whatever the data source defaults to`() {
        val cloak = CloakFixture()
        val serializable = MappedDataSource(cloak.dataSource) { it.apply { transactionIsolation = Connection.TRANSACTION_SERIALIZABLE } }

        val isolation = context(serializable).unrecorded {
            TransactionManager.current().exec("show transaction_isolation") { rows -> rows.next().let { rows.getString(1) } }
        }

        assertEquals("read committed", isolation)
    }

    @Test
    fun `a serialization failure and a deadlock answer busy, and other failures stay failures`() {
        val context = context(CloakFixture().dataSource)

        for (state in listOf("40001", "40P01")) {
            assertEquals(CloakErrorCode.BUSY, assertFailsWith<CloakException> { context.unrecorded { fail(state) } }.code)
        }
        for (state in listOf("23505", "08006", "57P01")) assertFailsWith<SQLException> { context.unrecorded { fail(state) } }
    }

    @Test
    fun `a database that cannot be reached answers busy`() {
        val nowhere = PGSimpleDataSource().apply {
            setUrl("jdbc:postgresql://localhost:1/cloak")
            connectTimeout = 1
        }

        assertCloakError(CloakErrorCode.BUSY) { CloakServer(nowhere).identity.get(TestClient().id) }
    }

    @Test
    fun `settings refuse a request limit the largest request would not fit in`() {
        val failure = assertFailsWith<IllegalArgumentException> {
            CloakSettings.builder().maxRequestBytes(Limits.MIN_REQUEST_BYTES - 1).build()
        }

        assertContains(failure.message.orEmpty(), "at least")
        assertEquals(Limits.DEFAULT_MAX_REQUEST_BYTES, CloakFixture().server.meta().limits.maxRequestBytes)
        assertEquals(
            Limits.MIN_REQUEST_BYTES,
            CloakFixture(CloakSettings.builder().maxRequestBytes(Limits.MIN_REQUEST_BYTES).build()).server.meta().limits.maxRequestBytes,
        )
    }

    @Test
    fun `the capabilities name the server's time and the accepted formats`() {
        val cloak = CloakFixture()

        assertEquals(cloak.clock.now(), cloak.server.meta().now)
        assertEquals(listOf(1), cloak.server.meta().blobFormats)
    }

    @Test
    fun `an operation reports its outcome after it ended, and a refusal reports its code`() {
        val events = RecordingEvents()
        val cloak = CloakFixture(CloakSettings.builder().events(events).build())
        val alice = cloak.user()

        assertCloakError(CloakErrorCode.IDENTITY_REQUIRED) { cloak.server.identity.get(TestClient().id) }
        cloak.server.identity.get(alice.id)

        assertEquals(listOf("registerIdentity ok", "getIdentity identity_required", "getIdentity ok"), events.seen)
    }

    @Test
    fun `a failing listener never fails the request`() {
        val cloak = CloakFixture(
            CloakSettings.builder().events(
                object : CloakEvents {
                    override fun operationCompleted(operation: String, outcome: String, duration: Duration) = error("listener bug")
                },
            ).build(),
        )

        val alice = cloak.user()

        assertEquals(alice.keys, cloak.server.identity.get(alice.id).keys)
    }

    /** A context over [dataSource], as the server builds one. */
    private fun context(dataSource: DataSource): CloakContext =
        CloakContext(Database.connect(dataSource), CloakClock(Clock.System), CloakSettings.defaults())

    /** Keeps the current connection busy. */
    private fun sleep(seconds: Double) {
        TransactionManager.current().exec("select pg_sleep($seconds)", explicitStatementType = StatementType.SELECT) { }
    }

    /** Raises an SQL error with [state] on the current connection. */
    private fun fail(state: String): Unit = throw SQLException("raised by the test", state)

    /** Runs [block] while another connection holds [user]'s identity row. */
    private fun <T> holdingIdentity(cloak: CloakFixture, user: TestClient, block: () -> T): T =
        cloak.dataSource.connection.use { connection: Connection ->
            connection.autoCommit = false
            connection.createStatement().use { it.execute("select 1 from cloak.identities where user_id = '${user.id.value}' for update") }
            try {
                block()
            } finally {
                connection.rollback()
            }
        }

    /** A data source that changes each connection [origin] gives. */
    private class MappedDataSource(private val origin: DataSource, private val change: (Connection) -> Connection) : DataSource by origin {
        override fun getConnection(): Connection = change(origin.connection)

        override fun getLogWriter(): PrintWriter? = origin.logWriter

        override fun getParentLogger(): Logger = origin.parentLogger
    }

    /** Records completed operations as short strings, without their durations. */
    private class RecordingEvents : CloakEvents {
        val seen: MutableList<String> = Collections.synchronizedList(mutableListOf())

        override fun operationCompleted(operation: String, outcome: String, duration: Duration) {
            seen += "$operation $outcome"
        }
    }
}
