package com.eduguard.alert;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.LocalDateTime;

/**
 * Records a security alert raised by one of the detection rules.
 * Alerts start as OPEN and an admin can mark them RESOLVED.
 * Examples: brute-force attempt, suspicious IP, login from a new IP.
 */
@Entity
@Table(name = "alerts")
@Getter
@Setter
@NoArgsConstructor
public class Alert {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** The user's email this alert is about. Can be null for IP-only alerts. */
    private String userEmail;

    /** The suspicious IP address. Can be null for user-only alerts. */
    private String ipAddress;

    /** Which rule triggered this alert: BRUTE_FORCE, SUSPICIOUS_IP, or NEW_IP_LOGIN. */
    @Column(nullable = false)
    private String ruleCode;

    /** A human-readable description of what happened. */
    @Column(nullable = false)
    private String message;

    /** Whether this alert is OPEN (needs attention) or RESOLVED (dealt with). */
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private AlertStatus status = AlertStatus.OPEN;

    /** When this alert was created. */
    @Column(nullable = false, updatable = false)
    private LocalDateTime createdAt;

    /** Automatically set createdAt before the first save. */
    @PrePersist
    protected void onCreate() {
        this.createdAt = LocalDateTime.now();
    }
}
