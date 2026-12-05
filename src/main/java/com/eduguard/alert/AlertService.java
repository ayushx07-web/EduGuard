package com.eduguard.alert;

import com.eduguard.log.LoginLogRepository;
import com.eduguard.user.Role;
import com.eduguard.user.User;
import com.eduguard.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

/**
 * Contains the three security rules that detect suspicious login behavior.
 * Each rule is a simple, separate method that checks recent login_log data
 * and creates an alert if something looks wrong.
 *
 * Rule A: BRUTE_FORCE — too many wrong passwords for one account
 * Rule B: SUSPICIOUS_IP — one IP trying many different accounts
 * Rule C: NEW_IP_LOGIN — a successful login from an IP never seen before
 */
@Service
public class AlertService {

    private static final Logger log = LoggerFactory.getLogger(AlertService.class);

    /** Time window to check for duplicate alerts (10 minutes). */
    private static final int DUPLICATE_WINDOW_MINUTES = 10;

    private final AlertRepository alertRepository;
    private final LoginLogRepository loginLogRepository;
    private final UserRepository userRepository;

    @Value("${eduguard.max-failed-attempts}")
    private int maxFailedAttempts;

    @Value("${eduguard.failed-window-minutes}")
    private int failedWindowMinutes;

    @Value("${eduguard.lock-minutes}")
    private int lockMinutes;

    @Value("${eduguard.ip-window-minutes}")
    private int ipWindowMinutes;

    @Value("${eduguard.ip-distinct-emails-limit}")
    private int ipDistinctEmailsLimit;

    public AlertService(AlertRepository alertRepository,
                        LoginLogRepository loginLogRepository,
                        UserRepository userRepository) {
        this.alertRepository = alertRepository;
        this.loginLogRepository = loginLogRepository;
        this.userRepository = userRepository;
    }

    /**
     * Rule A: BRUTE_FORCE
     * Check if the same email has 3 or more failed login attempts in the last 5 minutes.
     * If yes:
     *   - Lock the account for 15 minutes (but NEVER lock an ADMIN account,
     *     because admin lockout would block system recovery)
     *   - Create an alert
     */
    public void checkBruteForce(User user) {
        LocalDateTime since = LocalDateTime.now().minusMinutes(failedWindowMinutes);
        long recentFails = loginLogRepository.countRecentFailedByEmail(user.getEmail(), since);

        if (recentFails >= maxFailedAttempts) {
            // Security: never lock an ADMIN account — it would block recovery
            if (user.getRole() != Role.ADMIN) {
                user.setLocked(true);
                user.setLockedUntil(LocalDateTime.now().plusMinutes(lockMinutes));
                userRepository.save(user);
                log.warn("Account locked for {}: {} failed attempts in {} minutes",
                        user.getEmail(), recentFails, failedWindowMinutes);
            } else {
                log.warn("ADMIN account {} has {} failed attempts but will NOT be locked",
                        user.getEmail(), recentFails);
            }

            // Create alert (for both regular users and admins)
            createAlertIfNotDuplicate(
                    "BRUTE_FORCE",
                    user.getEmail(),
                    null,
                    "Brute force detected: " + recentFails + " failed login attempts for "
                            + user.getEmail() + " in the last " + failedWindowMinutes + " minutes"
            );
        }
    }

    /**
     * Rule B: SUSPICIOUS_IP
     * Check if the same IP has failed login attempts for 3 or more different emails
     * in the last 10 minutes. This suggests someone is trying many accounts from one place.
     */
    public void checkSuspiciousIp(String ipAddress) {
        LocalDateTime since = LocalDateTime.now().minusMinutes(ipWindowMinutes);
        long distinctEmails = loginLogRepository.countDistinctFailedEmailsByIp(ipAddress, since);

        if (distinctEmails >= ipDistinctEmailsLimit) {
            createAlertIfNotDuplicate(
                    "SUSPICIOUS_IP",
                    null,
                    ipAddress,
                    "Suspicious IP: " + ipAddress + " has failed logins for "
                            + distinctEmails + " different emails in the last "
                            + ipWindowMinutes + " minutes"
            );
        }
    }

    /**
     * Rule C: NEW_IP_LOGIN
     * A successful login from an IP this user has never logged in from before.
     * This could mean someone else has the user's password.
     * We skip this alert for the user's very first login ever (they have no history yet).
     */
    public void checkNewIpLogin(User user, String ipAddress) {
        // Skip if this is the user's very first successful login ever
        boolean hasAnyPreviousLogin = loginLogRepository.existsByUserEmailAndSuccessTrue(user.getEmail());
        if (!hasAnyPreviousLogin) {
            return;
        }

        // Check if this IP has been used before by this user
        boolean knownIp = loginLogRepository.existsByUserEmailAndIpAddressAndSuccessTrue(
                user.getEmail(), ipAddress);

        if (!knownIp) {
            createAlertIfNotDuplicate(
                    "NEW_IP_LOGIN",
                    user.getEmail(),
                    ipAddress,
                    "New IP login: " + user.getEmail() + " logged in from "
                            + ipAddress + " for the first time"
            );
        }
    }

    /**
     * Create an alert ONLY if a similar OPEN alert does not already exist in the last 10 minutes.
     * This prevents flooding the alerts table with duplicates when the same thing keeps happening.
     */
    private void createAlertIfNotDuplicate(String ruleCode, String email, String ipAddress,
                                            String message) {
        LocalDateTime since = LocalDateTime.now().minusMinutes(DUPLICATE_WINDOW_MINUTES);
        // countRecentDuplicate returns a Long; > 0 means a duplicate exists
        long duplicateCount = alertRepository.countRecentDuplicate(ruleCode, email, ipAddress, since);

        if (duplicateCount == 0) {
            Alert alert = new Alert();
            alert.setRuleCode(ruleCode);
            alert.setUserEmail(email);
            alert.setIpAddress(ipAddress);
            alert.setMessage(message);
            alert.setStatus(AlertStatus.OPEN);
            alertRepository.save(alert);
            log.info("Alert created: [{}] {}", ruleCode, message);
        }
    }
}
