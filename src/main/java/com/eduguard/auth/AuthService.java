package com.eduguard.auth;

import com.eduguard.alert.AlertService;
import com.eduguard.common.UnauthorizedException;
import com.eduguard.log.LoginLog;
import com.eduguard.log.LoginLogRepository;
import com.eduguard.risk.RiskService;
import com.eduguard.user.Role;
import com.eduguard.user.User;
import com.eduguard.user.UserRepository;
import com.eduguard.user.UserSummaryDto;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Optional;

/**
 * Handles the login flow. This is the most important class in the security design.
 * Every login attempt (success or failure) is recorded in login_log.
 * After each attempt, we check the security rules (brute force, suspicious IP, new IP).
 *
 * The login method follows these steps in strict order:
 * 1. Look up user by email
 * 2. Check if account is locked
 * 3. Check password
 * 4. On success: record log, reset failures, check new IP, update session
 */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final LoginLogRepository loginLogRepository;
    private final BCryptPasswordEncoder passwordEncoder;
    private final AlertService alertService;
    private final RiskService riskService;

    @Value("${eduguard.lock-minutes}")
    private int lockMinutes;

    public AuthService(UserRepository userRepository,
                       LoginLogRepository loginLogRepository,
                       BCryptPasswordEncoder passwordEncoder,
                       AlertService alertService,
                       RiskService riskService) {
        this.userRepository = userRepository;
        this.loginLogRepository = loginLogRepository;
        this.passwordEncoder = passwordEncoder;
        this.alertService = alertService;
        this.riskService = riskService;
    }

    /**
     * Attempt to log in a user. This method follows a strict order:
     *
     * Step 1: Look up user by email.
     *   - If not found: log UNKNOWN_EMAIL, check suspicious IP rule, return 401.
     *
     * Step 2: Check if account is locked.
     *   - If locked and lock hasn't expired: log ACCOUNT_LOCKED, return 401.
     *   - If lock has expired: auto-unlock and continue.
     *
     * Step 3: Check password.
     *   - If wrong: log WRONG_PASSWORD, increase failedAttempts, check brute force and
     *     suspicious IP rules, update risk level, return 401.
     *
     * Step 4: Password correct — success!
     *   - Log OK, reset failedAttempts, check new IP rule, update lastLogin,
     *     update risk level, store session, return user summary.
     *
     * SECURITY: Wrong email and wrong password return the SAME error message
     * ("Invalid email or password") so attackers cannot tell if an email exists.
     * This prevents "user enumeration" attacks.
     *
     * NOTE: This method is NOT @Transactional. If it were, Spring would roll back
     * the transaction when UnauthorizedException is thrown, erasing the login log entry
     * and any alert/risk updates we made before throwing. We want those writes to persist
     * even on a failed login — that is the whole point of the audit log.
     */
    public UserSummaryDto login(String email, String rawPassword, String ipAddress,
                                HttpSession session) {

        // --- Step 1: Look up user by email ---
        Optional<User> optionalUser = userRepository.findByEmail(email);

        if (optionalUser.isEmpty()) {
            // User does not exist — log and check IP rule
            saveLog(email, ipAddress, false, "UNKNOWN_EMAIL");
            alertService.checkSuspiciousIp(ipAddress);
            // Security: same message as wrong password to prevent user enumeration
            throw new UnauthorizedException("Invalid email or password");
        }

        User user = optionalUser.get();

        // --- Step 2: Check if account is locked ---
        if (user.isLocked()) {
            if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(LocalDateTime.now())) {
                // Lock is still active
                saveLog(email, ipAddress, false, "ACCOUNT_LOCKED");
                // Security: same message — don't reveal the account is locked
                throw new UnauthorizedException("Invalid email or password");
            } else {
                // Lock has expired — auto-unlock the account
                user.setLocked(false);
                user.setFailedAttempts(0);
                user.setLockedUntil(null);
                userRepository.save(user);
            }
        }

        // --- Step 3: Check password ---
        if (!passwordEncoder.matches(rawPassword, user.getPasswordHash())) {
            // Wrong password
            saveLog(email, ipAddress, false, "WRONG_PASSWORD");
            user.setFailedAttempts(user.getFailedAttempts() + 1);
            userRepository.save(user);

            // Check security rules
            alertService.checkBruteForce(user);
            alertService.checkSuspiciousIp(ipAddress);

            // Update risk level after a failed attempt
            riskService.updateRisk(user);

            // Security: same message as unknown email
            throw new UnauthorizedException("Invalid email or password");
        }

        // --- Step 4: Password correct — success! ---
        saveLog(email, ipAddress, true, "OK");

        // Reset failed attempts on successful login
        user.setFailedAttempts(0);

        // Check if this is a new IP (Rule C)
        alertService.checkNewIpLogin(user, ipAddress);

        // Update last login info
        user.setLastLoginAt(LocalDateTime.now());
        user.setLastLoginIp(ipAddress);

        // Update risk level
        riskService.updateRisk(user);

        userRepository.save(user);

        // Store user info in the session — this is how we track "logged in"
        session.setAttribute(SessionHelper.USER_ID_KEY, user.getId());
        session.setAttribute(SessionHelper.ROLE_KEY, user.getRole().name());

        return UserSummaryDto.fromUser(user);
    }

    /**
     * Save a login attempt to the login_log table and immediately flush it to the database.
     * We use saveAndFlush (not just save) so that alert and risk queries in the same
     * transaction can see the new row right away. Without flush, the row stays in the
     * JPA cache and COUNT queries would miss it.
     * This is called for every login attempt, success or failure.
     */
    private void saveLog(String email, String ipAddress, boolean success, String reason) {
        LoginLog log = new LoginLog();
        log.setUserEmail(email);
        log.setIpAddress(ipAddress);
        log.setSuccess(success);
        log.setReason(reason);
        loginLogRepository.saveAndFlush(log);
    }
}
