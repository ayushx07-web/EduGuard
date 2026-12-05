package com.eduguard.common;

import jakarta.servlet.http.HttpServletRequest;

/**
 * A simple helper class to extract the client's IP address from the request.
 * We use request.getRemoteAddr() which gives us the direct connection IP.
 * Comment: We do not trust forwarded headers (like X-Forwarded-For) in this
 * simple version because they can be spoofed. In production behind a load
 * balancer, you would configure trusted proxies.
 */
public final class ClientIp {

    private ClientIp() {
        // Utility class — no instances needed
    }

    /**
     * Get the client IP from the request.
     * Uses getRemoteAddr() which is the simplest and safest approach.
     */
    public static String getFrom(HttpServletRequest request) {
        return request.getRemoteAddr();
    }
}
