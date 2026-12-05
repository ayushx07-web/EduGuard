package com.eduguard.common;

/**
 * Thrown when a requested resource (user, alert, etc.) does not exist.
 * The GlobalExceptionHandler catches this and returns a 404 response.
 */
public class ResourceNotFoundException extends RuntimeException {
    public ResourceNotFoundException(String message) {
        super(message);
    }
}
