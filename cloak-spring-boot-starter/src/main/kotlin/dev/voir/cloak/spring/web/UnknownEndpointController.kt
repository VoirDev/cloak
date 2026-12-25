package dev.voir.cloak.spring.web

import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.spring.web.CloakController.Companion.operation
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpHeaders
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping

/**
 * Answers every request below `/cloak/v1` that no operation of the contract takes, so it gets a Cloak
 * problem and never the host's error page: `404 not_found` for an unknown path, `405
 * method_not_allowed` with `Allow` for a path that has other methods. Its pattern is the least
 * specific one, so Spring prefers any operation that fits.
 *
 * @property mappings Spring's handler mappings, looked up per request since they are built from the controllers.
 * @param problems Builds the problems.
 */
@RestController
internal class UnknownEndpointController(
    private val mappings: ObjectProvider<RequestMappingHandlerMapping>,
    problems: Problems,
) : CloakController(problems) {
    /** Any method of `/cloak/v1/…` no operation takes. */
    @RequestMapping("${CloakPaths.BASE}/**")
    fun refuse(request: HttpServletRequest, response: HttpServletResponse) {
        val allowed = mappings.flatMap { it.handlerMethods.entries }
            .filter { (info, handler) -> handler.operation != null && info.pathPatternsCondition?.getMatchingCondition(request) != null }
            .flatMap { (info, _) -> info.methodsCondition.methods.map { it.name } }
            .toSortedSet()
        if (allowed.isEmpty()) throw Params.notFound("path")
        response.setHeader(HttpHeaders.ALLOW, allowed.joinToString(", "))
        throw RequestRefusal(CloakException(CloakErrorCode.METHOD_NOT_ALLOWED, "This path takes ${allowed.joinToString(" and ")} only."))
    }
}
