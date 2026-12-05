package com.eduguard.user;

import com.eduguard.common.BadRequestException;
import com.eduguard.common.ConflictException;
import com.eduguard.common.ResourceNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Business logic for user operations: registration and password validation.
 * Controllers call this service instead of talking to the repository directly.
 */
@Service
public class UserService {

    private final UserRepository userRepository;
    private final BCryptPasswordEncoder passwordEncoder;

    public UserService(UserRepository userRepository, BCryptPasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    /**
     * Register a new user.
     * - Checks password strength
     * - Checks the email is not already taken
     * - Only allows STUDENT or TEACHER roles (ADMIN cannot be created via registration)
     * - Hashes the password with BCrypt before saving
     */
    public User register(String fullName, String email, String rawPassword, String roleName) {
        // Security: reject role=ADMIN from registration — admins are created only via the seeder
        if ("ADMIN".equalsIgnoreCase(roleName)) {
            throw new BadRequestException("Cannot register as ADMIN");
        }

        // Basic XSS check: reject names with angle brackets
        if (fullName.contains("<") || fullName.contains(">")) {
            throw new BadRequestException("Full name cannot contain < or > characters");
        }

        // Parse and validate role
        Role role;
        try {
            role = Role.valueOf(roleName.toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new BadRequestException("Role must be STUDENT or TEACHER");
        }

        // Check password strength
        validatePassword(rawPassword);

        // Check for duplicate email
        if (userRepository.existsByEmail(email)) {
            throw new ConflictException("Email is already registered");
        }

        // Create user with hashed password — never store the plain-text password
        User user = new User();
        user.setFullName(fullName);
        user.setEmail(email);
        user.setPasswordHash(passwordEncoder.encode(rawPassword));
        user.setRole(role);

        return userRepository.save(user);
    }

    /**
     * Password strength check: at least 8 characters, at least one letter, at least one digit.
     * This is a simple rule. A real app might check for common passwords too.
     */
    public void validatePassword(String password) {
        if (password == null || password.length() < 8) {
            throw new BadRequestException("Password must be at least 8 characters long");
        }
        boolean hasLetter = false;
        boolean hasDigit = false;
        for (char c : password.toCharArray()) {
            if (Character.isLetter(c)) hasLetter = true;
            if (Character.isDigit(c)) hasDigit = true;
        }
        if (!hasLetter || !hasDigit) {
            throw new BadRequestException("Password must contain at least one letter and one digit");
        }
    }

    /** Find a user by ID or throw 404. Used when we need the user object. */
    public User findById(Long id) {
        return userRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
    }
}
