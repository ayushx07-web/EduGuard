package com.eduguard.auth;

import com.eduguard.common.ForbiddenException;
import com.eduguard.common.UnauthorizedException;
import jakarta.servlet.http.HttpSession;

/**
 * Helper class to check if a user is logged in and what role they have.
 * Controllers call these methods at the top of each protected endpoint.
 *
 * A real production app would use Spring Security filters instead.
 * This manual approach keeps the flow easy to follow for a beginner.
 */
public final class SessionHelper {

    /** Key used to store the user ID in the HTTP session. */
    public static final String USER_ID_KEY = "userId";
    /** Key used to store the user's role in the HTTP session. */
    public static final String ROLE_KEY = "role";

    private SessionHelper() {
        // Utility class — no instances needed
    }

    /**
     * Check that the user is logged in. Returns their user ID.
     * Throws 401 if the session has no userId (meaning they are not logged in).
     */
    public static Long requireLogin(HttpSession session) {
        Object userId = session.getAttribute(USER_ID_KEY);
        if (userId == null) {
            throw new UnauthorizedException("You must be logged in to access this resource");
        }
        return (Long) userId;
    }

    /**
     * Check that the user is logged in AND is an ADMIN.
     * Throws 401 if not logged in, or 403 if logged in but not admin.
     */
    public static Long requireAdmin(HttpSession session) {
        Long userId = requireLogin(session);
        String role = (String) session.getAttribute(ROLE_KEY);
        if (!"ADMIN".equals(role)) {
            throw new ForbiddenException("Only admins can access this resource");
        }
        return userId;
    }
}
