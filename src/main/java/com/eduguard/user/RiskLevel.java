package com.eduguard.user;

/**
 * Risk level assigned to each user based on how many failed logins they have
 * in the last 24 hours. LOW means normal, MEDIUM means watch this user,
 * HIGH means something suspicious is happening.
 */
public enum RiskLevel {
    LOW,
    MEDIUM,
    HIGH
}
