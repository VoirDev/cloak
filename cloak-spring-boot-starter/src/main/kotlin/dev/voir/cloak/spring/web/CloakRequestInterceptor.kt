package dev.voir.cloak.spring.web

import dev.voir.cloak.server.CloakServer
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.spring.guard.Admission
import dev.voir.cloak.spring.web.CloakController.Companion.isCloak
import dev.voir.cloak.spring.web.CloakController.Companion.operation
import dev.voir.cloak.spring.web.RequestSizeFilter.Companion.isLimited
import dev.voir.cloak.spring.web.mapping.Wire
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.CacheControl
import org.springframework.http.HttpHeaders
import org.springframework.http.InvalidMediaTypeException
import org.springframework.http.MediaType
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.method.HandlerMethod
import org.springframework.web.servlet.HandlerInterceptor

/**
 * Admits every Cloak request in one place, before its body is read: resolves the caller
 * (`401 unauthenticated` without a session), asks the host's guard (`429 rate_limited`), refuses a
 * deleted caller (`410 identity_deleted`, `PROTOCOL.md` §5.7), so a deleted user's every request
 * answers the same, and refuses a body that is not JSON (`415 unsupported_media_type`) and a query that
 * cannot be read (`400 validation_failed`). Operations check deletion again inside their transaction,
 * which is what counts. A request that came past the size limit is not served (`404 not_found`).
 *
 * Only `getMeta` needs no session. Every answer is JSON, whatever the client accepts or the host could
 * write instead, and is never cached.
 *
 * @property cloak Cloak operations.
 * @property callers Caller resolution.
 * @property admission The host's request guard.
 */
internal class CloakRequestInterceptor(
    private val cloak: CloakServer,
    private val callers: Callers,
    private val admission: Admission,
) : HandlerInterceptor {
    /** Admits or refuses the request; the host's own handlers pass untouched. */
    override fun preHandle(request: HttpServletRequest, response: HttpServletResponse, handler: Any): Boolean {
        if (handler !is HandlerMethod || !handler.isCloak) return true
        response.contentType = MediaType.APPLICATION_JSON_VALUE
        response.setHeader(HttpHeaders.CACHE_CONTROL, CacheControl.noStore().headerValue)
        if (!request.isLimited) throw Params.notFound("path")
        val operation = handler.operation
        if (operation == null || operation == PUBLIC_OPERATION) return true
        val caller = callers.requireHost(request)
        admission.admit(caller, operation)
        try {
            cloak.identity.requireNotDeleted(caller.userId)
        } catch (refusal: CloakException) {
            throw RequestRefusal(refusal)
        }
        if (handler.methodParameters.any { it.hasParameterAnnotation(RequestBody::class.java) } && !isJson(request)) {
            throw CloakController.notJson()
        }
        requireReadableQuery(request)
        return true
    }

    /** Has the container parse the query now, which fails for a broken escape or too many parameters. */
    private fun requireReadableQuery(request: HttpServletRequest) {
        try {
            request.parameterMap
        } catch (_: IllegalStateException) {
            throw Wire.invalid("#/query", "format", "Cannot be read.")
        }
    }

    /** The public operation and media types. */
    private companion object {
        /** `GET /meta`. */
        const val PUBLIC_OPERATION = "getMeta"

        /** Whether the body is declared `application/json`, with any parameters. */
        fun isJson(request: HttpServletRequest): Boolean =
            try {
                request.contentType?.let(MediaType::parseMediaType)?.equalsTypeAndSubtype(MediaType.APPLICATION_JSON) == true
            } catch (_: InvalidMediaTypeException) {
                false
            }
    }
}
