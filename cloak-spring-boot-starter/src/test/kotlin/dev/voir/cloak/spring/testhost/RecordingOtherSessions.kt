package dev.voir.cloak.spring.testhost

import dev.voir.cloak.spring.auth.CloakOtherSessions
import jakarta.servlet.http.HttpServletRequest
import java.util.concurrent.CopyOnWriteArrayList

/** Records whose other sessions it is asked to end; for `clinging-…` it fails. */
class RecordingOtherSessions : CloakOtherSessions {
    /** The host ids it was asked about. */
    val asked: MutableList<String> = CopyOnWriteArrayList()

    override fun end(request: HttpServletRequest, hostUserId: String) {
        check(request.getHeader(CloakTestApplication.USER_HEADER) == hostUserId)
        asked += hostUserId
        check(!hostUserId.startsWith("clinging-")) { "The session store of $hostUserId is down." }
    }
}
