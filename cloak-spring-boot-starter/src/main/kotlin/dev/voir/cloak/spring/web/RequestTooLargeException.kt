package dev.voir.cloak.spring.web

import dev.voir.cloak.server.error.CloakErrorCode
import dev.voir.cloak.server.error.CloakException
import java.io.IOException

/** A request body ran past the request size limit while it was read; answered `413 payload_too_large`. */
internal class RequestTooLargeException : IOException("The request body is larger than the limit.") {
    /** The refusal it is answered with. */
    companion object {
        /**
         * The refusal of a body over the limit.
         *
         * @return The refusal to answer.
         */
        fun refusal(): RequestRefusal =
            RequestRefusal(
                CloakException(
                    CloakErrorCode.PAYLOAD_TOO_LARGE,
                    "The request body is larger than the server accepts; see maxRequestBytes in GET /meta.",
                ),
            )
    }
}
