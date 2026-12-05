package com.eduguard.log;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.LocalDateTime;

/**
 * Records every login attempt, whether it succeeded or failed.
 * This table is append-only: the code never updates or deletes rows.
 * This gives us a complete audit trail for security analysis.
 */
@Entity
@Table(name = "login_log")
@Getter
@Setter
@NoArgsConstructor
public class LoginLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** The email address that was typed in, even if no account exists for it. */
    @Column(nullable = false)
    private String userEmail;

    /** The IP address the request came from. */
    @Column(nullable = false)
    private String ipAddress;

    /** True if the login was successful, false if it failed. */
    @Column(nullable = false)
    private boolean success;

    /**
     * Why the attempt succeeded or failed.
     * Values: OK, WRONG_PASSWORD, UNKNOWN_EMAIL, ACCOUNT_LOCKED
     */
    @Column(nullable = false)
    private String reason;

    /** When this login attempt happened. */
    @Column(nullable = false)
    private LocalDateTime attemptTime;

    /** Automatically set attemptTime before the first save. */
    @PrePersist
    protected void onCreate() {
        this.attemptTime = LocalDateTime.now();
    }
}
