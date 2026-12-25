package dev.voir.cloak.spring.web

import dev.voir.cloak.api.models.Problem
import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import dev.voir.cloak.server.error.FieldError
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.http.converter.HttpMessageNotReadableException
import org.springframework.web.util.DisconnectedClientHelper
import org.springframework.web.ErrorResponse
import org.springframework.web.HttpMediaTypeNotSupportedException
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.method.HandlerMethod
import org.springframework.web.servlet.HandlerMapping
import tools.jackson.core.JacksonException

/**
 * What every Cloak controller shares: each failure is answered with an RFC 9457 problem of a stable
 * code. The handlers belong to the controllers and are no advice, since Spring asks a controller's own
 * before any `@ControllerAdvice`: whatever the host declares, it never replaces Cloak's problems, and
 * Cloak's handling never touches the host's endpoints.
 *
 * @property problems Builds the problems.
 */
internal abstract class CloakController(
    private val problems: Problems,
) {
    /**
     * A refusal of a Cloak operation; `busy` and `rate_limited` say when to retry.
     *
     * @param failure The operation's refusal.
     * @param request The refused request.
     * @return The problem response.
     */
    @ExceptionHandler(CloakException::class)
    fun refused(failure: CloakException, request: HttpServletRequest): ResponseEntity<Problem> =
        respond(problems.of(failure, request.requestURI), failure.retryAfterSeconds)

    /**
     * A request refused before its operation ran.
     *
     * @param failure Why.
     * @param request The refused request.
     * @param handler The Cloak handler that would have served it.
     * @return The problem response.
     */
    @ExceptionHandler(RequestRefusal::class)
    fun refused(failure: RequestRefusal, request: HttpServletRequest, handler: HandlerMethod): ResponseEntity<Problem> =
        respond(problems.refused(failure.refusal, handler.operation, request.requestURI), failure.refusal.retryAfterSeconds)

    /**
     * A body that is not JSON or does not fit the request schema, or that ran past the request size
     * limit while it was read (`payload_too_large`).
     *
     * @param failure Why the body could not be read.
     * @param request The refused request.
     * @param handler The Cloak handler that would have served it.
     * @return The problem response.
     */
    @ExceptionHandler(HttpMessageNotReadableException::class)
    fun unreadable(failure: HttpMessageNotReadableException, request: HttpServletRequest, handler: HandlerMethod): ResponseEntity<Problem> {
        if (failure.isTooLarge) return refused(RequestTooLargeException.refusal(), request, handler)
        val path = (failure.cause as? JacksonException)?.path.orEmpty()
        val pointer = path.joinToString("") { "/" + (it.propertyName ?: it.index.toString()) }
        val refusal = CloakException(
            CloakErrorCode.VALIDATION_FAILED,
            "The request body does not match the schema.",
            fieldErrors = listOf(FieldError(pointer, "schema", "Missing, null, repeated or of the wrong type.")),
            change = path.getOrNull(1)?.index?.takeIf { it >= 0 && path.first().propertyName == "changes" },
        )
        return refused(RequestRefusal(refusal), request, handler)
    }

    /**
     * Anything else. Framework rejections of a malformed request, such as a missing body, become
     * `validation_failed`; the rest is logged with a trace id and never shown to the client.
     *
     * The log names the handler's route template and `operationId`, never the request's path,
     * which holds vault, node and user ids, and shows the failure without its messages. A client that
     * went away before it had its answer is no failure.
     *
     * @param failure What went wrong.
     * @param request The failed request.
     * @param response Its response; committed once part of the answer was sent.
     * @param handler The Cloak handler that served it.
     * @return The problem response; `null` when nobody is there to read it.
     */
    @ExceptionHandler(Exception::class)
    fun unexpected(
        failure: Exception,
        request: HttpServletRequest,
        response: HttpServletResponse,
        handler: HandlerMethod,
    ): ResponseEntity<Problem>? {
        if (failure.isTooLarge) return refused(RequestTooLargeException.refusal(), request, handler)
        // A broken connection to a database or a store looks the same, but fails before the answer began.
        if (response.isCommitted && DisconnectedClientHelper.isClientDisconnectedException(failure)) return null
        if (failure is HttpMediaTypeNotSupportedException) return refused(notJson(), request, handler)
        if (failure is ErrorResponse && failure.statusCode.is4xxClientError) {
            val detail = failure.body.detail ?: "The request is malformed."
            return refused(RequestRefusal(CloakException(CloakErrorCode.VALIDATION_FAILED, detail)), request, handler)
        }
        val traceId = Problems.traceId()
        logger.error(
            "Cloak request {} {} ({}) failed [traceId={}]",
            request.method,
            request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE),
            handler.operation,
            traceId,
            LoggedFailure(failure),
        )
        return respond(problems.of(CloakException(CloakErrorCode.INTERNAL_ERROR, "Unexpected failure."), request.requestURI, traceId), null)
    }

    /** Whether the body ran past the size limit while it was read. */
    private val Exception.isTooLarge: Boolean
        get() = generateSequence<Throwable>(this) { it.cause }.any { it is RequestTooLargeException }

    /** The problem's response, with `Retry-After` when there is a time to retry. */
    private fun respond(problem: Problem, retryAfterSeconds: Int?): ResponseEntity<Problem> {
        val response = ResponseEntity.status(problem.status).contentType(MediaType.APPLICATION_PROBLEM_JSON)
        retryAfterSeconds?.let { response.header(HttpHeaders.RETRY_AFTER, it.toString()) }
        return response.body(problem)
    }

    /** What the starter's other parts know of a Cloak handler. */
    companion object {
        /** Logger of unexpected failures. */
        private val logger = LoggerFactory.getLogger(CloakController::class.java)

        /** The `operationId` a handler serves; `null` for the one that answers unknown paths and methods. */
        val HandlerMethod.operation: String? get() = getMethodAnnotation(CloakOperation::class.java)?.value

        /** Whether a handler is Cloak's. */
        val HandlerMethod.isCloak: Boolean get() = CloakController::class.java.isAssignableFrom(beanType)

        /**
         * The refusal of a body that is not `application/json`.
         *
         * @return The refusal to throw.
         */
        fun notJson(): RequestRefusal =
            RequestRefusal(CloakException(CloakErrorCode.UNSUPPORTED_MEDIA_TYPE, "The body must be application/json."))
    }
}
