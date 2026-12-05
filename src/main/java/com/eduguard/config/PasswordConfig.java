package com.eduguard.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

/**
 * Creates a BCryptPasswordEncoder bean that can be injected anywhere.
 * BCrypt is a one-way hashing algorithm designed for passwords. It automatically
 * adds a random salt, so even identical passwords get different hashes.
 *
 * Note: We import ONLY spring-security-crypto (the small hashing library),
 * NOT spring-boot-starter-security (the full security framework).
 */
@Configuration
public class PasswordConfig {

    @Bean
    public BCryptPasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
