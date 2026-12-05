package com.eduguard.config;

import com.eduguard.user.Role;
import com.eduguard.user.User;
import com.eduguard.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Seeds the database with test users when running in "dev" or "test" profile.
 * This runs automatically when the application starts.
 *
 * IMPORTANT: The plain-text password is ONLY used here to generate a hash.
 * It is NEVER stored in the database — only the BCrypt hash is saved.
 * These are dev-only credentials. A real production app would not have this.
 */
@Component
@Profile({"dev", "test"})
public class DataSeeder implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DataSeeder.class);

    private final UserRepository userRepository;
    private final BCryptPasswordEncoder passwordEncoder;

    public DataSeeder(UserRepository userRepository, BCryptPasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(String... args) {
        // Only seed if the database is empty (avoids duplicates on restart)
        if (userRepository.count() > 0) {
            log.info("Database already has users — skipping seed.");
            return;
        }

        // Dev-only password, hashed with BCrypt before saving
        String hash = passwordEncoder.encode("Password@123");

        createUser("admin@eduguard.local", "Admin User", hash, Role.ADMIN);
        createUser("teacher1@eduguard.local", "Teacher One", hash, Role.TEACHER);
        createUser("teacher2@eduguard.local", "Teacher Two", hash, Role.TEACHER);
        createUser("student1@eduguard.local", "Student One", hash, Role.STUDENT);
        createUser("student2@eduguard.local", "Student Two", hash, Role.STUDENT);
        createUser("student3@eduguard.local", "Student Three", hash, Role.STUDENT);

        log.info("Seeded 6 test users (1 admin, 2 teachers, 3 students).");
    }

    /** Helper to create and save one user. */
    private void createUser(String email, String fullName, String passwordHash, Role role) {
        User user = new User();
        user.setEmail(email);
        user.setFullName(fullName);
        user.setPasswordHash(passwordHash);
        user.setRole(role);
        userRepository.save(user);
    }
}
