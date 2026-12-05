package com.eduguard.common;

/**
 * Thrown when a user tries to access a protected endpoint without being logged in.
 * The GlobalExceptionHandler catches this and returns a 401 Unauthorized response.
 */
public class UnauthorizedException extends RuntimeException {
    public UnauthorizedException(String message) {
        super(message);
    }
}
