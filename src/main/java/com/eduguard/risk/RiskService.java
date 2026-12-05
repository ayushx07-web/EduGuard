package com.eduguard.risk;

import com.eduguard.log.LoginLogRepository;
import com.eduguard.user.RiskLevel;
import com.eduguard.user.User;
import com.eduguard.user.UserRepository;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

/**
 * Calculates and updates the risk level for a user based on recent login failures.
 * The risk level is a simple indicator: how many times has this user's account
 * had wrong-password attempts in the last 24 hours?
 *
 * This is rule-based analysis. It could be upgraded to use an AI model later.
 */
@Service
public class RiskService {

    /** 0 to 2 failed attempts in 24 hours = LOW risk (normal behavior) */
    private static final int LOW_THRESHOLD = 2;

    /** 3 to 5 failed attempts in 24 hours = MEDIUM risk (worth watching) */
    private static final int MEDIUM_THRESHOLD = 5;

    /** 6 or more failed attempts in 24 hours = HIGH risk (suspicious) */
    // Anything above MEDIUM_THRESHOLD is HIGH

    private final LoginLogRepository loginLogRepository;
    private final UserRepository userRepository;

    public RiskService(LoginLogRepository loginLogRepository, UserRepository userRepository) {
        this.loginLogRepository = loginLogRepository;
        this.userRepository = userRepository;
    }

    /**
     * Count the user's failed login attempts in the last 24 hours
     * and assign a risk level: LOW, MEDIUM, or HIGH.
     * This is called after every login attempt (success or failure).
     */
    public void updateRisk(User user) {
        LocalDateTime since = LocalDateTime.now().minusHours(24);
        long failedCount = loginLogRepository.countFailedSince(user.getEmail(), since);

        RiskLevel newLevel;
        if (failedCount <= LOW_THRESHOLD) {
            newLevel = RiskLevel.LOW;
        } else if (failedCount <= MEDIUM_THRESHOLD) {
            newLevel = RiskLevel.MEDIUM;
        } else {
            newLevel = RiskLevel.HIGH;
        }

        user.setRiskLevel(newLevel);
        userRepository.save(user);
    }
}
