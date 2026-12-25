package dev.voir.cloak.spring

import org.springframework.mock.web.MockHttpServletRequest

/** A copy of a request, to behave as a servlet container's does where the mock is more lenient. */
abstract class CopiedRequest(request: MockHttpServletRequest) : MockHttpServletRequest(request.servletContext, request.method, request.requestURI) {
    init {
        servletPath = request.servletPath
        pathInfo = request.pathInfo
        contentType = request.contentType
        setContent(request.contentAsByteArray)
        for (name in request.headerNames.asSequence().filter { !it.equals("Content-Length", ignoreCase = true) && !it.equals("Content-Type", ignoreCase = true) }) {
            addHeader(name, checkNotNull(request.getHeader(name)))
        }
    }
}

/** A request that does not say how long its body is, as one sent in chunks. */
class UnknownLength(request: MockHttpServletRequest) : CopiedRequest(request) {
    override fun getContentLength(): Int = -1

    override fun getContentLengthLong(): Long = -1
}

/** A request whose form, multipart body or query cannot be parsed: whoever tries fails as in a container. */
class UnreadableParameters(request: MockHttpServletRequest) : CopiedRequest(request) {
    override fun getParameter(name: String): String? = fail()

    override fun getParameterValues(name: String): Array<String>? = fail()

    override fun getParameterMap(): Map<String, Array<String>> = fail()

    override fun getParts(): Collection<jakarta.servlet.http.Part> = fail()

    private fun fail(): Nothing = throw IllegalStateException("The parameters cannot be parsed.")
}
