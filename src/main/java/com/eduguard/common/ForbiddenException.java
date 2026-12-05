package com.eduguard.common;

/**
 * Thrown when a logged-in user does not have permission for an action (e.g., non-admin
 * trying to access admin endpoints). Returns a 403 Forbidden response.
 */
public class ForbiddenException extends RuntimeException {
    public ForbiddenException(String message) {
        super(message);
    }
}
