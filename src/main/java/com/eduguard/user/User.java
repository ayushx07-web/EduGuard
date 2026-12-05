package com.eduguard.user;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.LocalDateTime;

/**
 * Represents a registered user (student, teacher, or admin).
 * Stores login-related security fields like failedAttempts and locked status.
 * The passwordHash field must NEVER appear in any API response.
 */
@Entity
@Table(name = "users")
@Getter
@Setter
@NoArgsConstructor
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Email is the username for login. Must be unique. */
    @Column(nullable = false, unique = true)
    private String email;

    @Column(nullable = false)
    private String fullName;

    /** BCrypt hash of the password. NEVER return this in any API response. */
    @Column(nullable = false)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Role role;

    /** How many consecutive wrong-password attempts since the last success. */
    @Column(nullable = false)
    private int failedAttempts = 0;

    /** True if the account is currently locked due to too many failed attempts. */
    @Column(nullable = false)
    private boolean locked = false;

    /** When the lock expires. Null if the account is not locked. */
    private LocalDateTime lockedUntil;

    /** Current risk level based on recent login failures. */
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private RiskLevel riskLevel = RiskLevel.LOW;

    /** When the user last logged in successfully. Null if never. */
    private LocalDateTime lastLoginAt;

    /** The IP address of the last successful login. Null if never. */
    private String lastLoginIp;

    /** When this account was created. */
    @Column(nullable = false, updatable = false)
    private LocalDateTime createdAt;

    /** Automatically set createdAt before the first save. */
    @PrePersist
    protected void onCreate() {
        this.createdAt = LocalDateTime.now();
    }
}
