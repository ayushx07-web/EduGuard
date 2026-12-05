package com.eduguard.common;

/**
 * Thrown when a request is invalid (e.g., weak password, invalid role).
 * The GlobalExceptionHandler catches this and returns a 400 Bad Request response.
 */
public class BadRequestException extends RuntimeException {
    public BadRequestException(String message) {
        super(message);
    }
}
