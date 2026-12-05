package com.eduguard.common;

/**
 * Thrown when an action would create a duplicate (e.g., registering an existing email).
 * The GlobalExceptionHandler catches this and returns a 409 Conflict response.
 */
public class ConflictException extends RuntimeException {
    public ConflictException(String message) {
        super(message);
    }
}
