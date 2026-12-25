package dev.voir.cloak.spring.auth

import jakarta.servlet.http.HttpServletRequest

/**
 * Ends every other sign-in of a user who replaced their keys (`PROTOCOL.md` §5.6). Reading needs no
 * signature, so until it is done whoever stole a session goes on reading with an honest server too.
 * Declare one as a bean: Cloak does not start without it. Implementable from Java.
 */
public fun interface CloakOtherSessions {
    /**
     * Ends all sessions of a user but the one that makes this request: refresh tokens, API tokens and
     * remembered devices too. Called once, after the new keys are stored. When it throws, the keys
     * stay replaced and Cloak logs the error: trying again is the host's part.
     *
     * @param request The request, whose session stays.
     * @param hostUserId The host's id of the user, as its [CloakPrincipalResolver] gave it.
     */
    public fun end(request: HttpServletRequest, hostUserId: String)
}
