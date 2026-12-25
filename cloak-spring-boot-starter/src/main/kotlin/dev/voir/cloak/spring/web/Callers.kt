package dev.voir.cloak.spring.web

import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.identity.domain.HostUserId
import dev.voir.cloak.server.identity.domain.UserId
import dev.voir.cloak.spring.auth.CloakOtherSessions
import dev.voir.cloak.spring.auth.CloakPrincipalResolver
import jakarta.servlet.http.HttpServletRequest

/**
 * Resolves who makes a request: always a user the host authenticated. Cloak has no guests. The
 * resolution is kept on the request, so the host's resolver runs once per request.
 *
 * @property resolver Host's principal resolver.
 * @property otherSessions Ends a user's other sessions in the host.
 */
internal class Callers(
    private val resolver: CloakPrincipalResolver,
    private val otherSessions: CloakOtherSessions,
) {
    /**
     * Returns the authenticated user's Cloak id.
     *
     * @param request Current request.
     * @return The user id derived from the host's id.
     * @throws RequestRefusal `unauthenticated` without a valid host session.
     * @throws IllegalArgumentException when the resolver returns an invalid host user id, a host bug.
     */
    fun require(request: HttpServletRequest): UserId = requireHost(request).userId

    /**
     * Has the host end the caller's other sessions; the core logs a failure, so it must not quote who
     * they are.
     *
     * @param request Current request, whose session stays.
     */
    fun endOtherSessions(request: HttpServletRequest) {
        val caller = requireHost(request)
        try {
            otherSessions.end(request, caller.value)
        } catch (failure: Exception) {
            throw LoggedFailure(failure)
        }
    }

    /**
     * Returns the authenticated user by the host's id.
     *
     * @param request Current request.
     * @return The host user id.
     * @throws RequestRefusal `unauthenticated` without a valid host session.
     * @throws IllegalArgumentException when the resolver returns an invalid host user id, a host bug.
     */
    fun requireHost(request: HttpServletRequest): HostUserId =
        request.getAttribute(ATTRIBUTE) as? HostUserId
            ?: HostUserId.of(
                HostFailure.asking { resolver.resolve(request) }
                    ?: throw RequestRefusal(CloakException(CloakErrorCode.UNAUTHENTICATED, "Sign in to the application first.")),
            ).also { request.setAttribute(ATTRIBUTE, it) }

    /** Request attribute names. */
    private companion object {
        /** Attribute holding the resolved caller. */
        val ATTRIBUTE: String = Callers::class.java.name + ".caller"
    }
}
