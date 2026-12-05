package com.eduguard.admin;

import com.eduguard.alert.AlertDto;
import com.eduguard.alert.AlertRepository;
import com.eduguard.alert.AlertStatus;
import com.eduguard.alert.Alert;
import com.eduguard.common.BadRequestException;
import com.eduguard.common.ConflictException;
import com.eduguard.common.ResourceNotFoundException;
import com.eduguard.log.LoginLog;
import com.eduguard.log.LoginLogRepository;
import com.eduguard.user.*;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.*;

/**
 * Business logic for all admin-only operations: viewing users, logs, alerts,
 * unlocking accounts, resolving alerts, generating the security summary,
 * and exporting logs as CSV.
 */
@Service
public class AdminService {

    private final UserRepository userRepository;
    private final LoginLogRepository loginLogRepository;
    private final AlertRepository alertRepository;

    public AdminService(UserRepository userRepository,
                        LoginLogRepository loginLogRepository,
                        AlertRepository alertRepository) {
        this.userRepository = userRepository;
        this.loginLogRepository = loginLogRepository;
        this.alertRepository = alertRepository;
    }

    /** List users with optional filters and pagination. */
    public Page<AdminUserDto> listUsers(String role, Boolean locked, String riskLevel,
                                         int page, int size) {
        // Cap page size at 50 to prevent huge queries
        int safeSize = Math.min(size, 50);
        Pageable pageable = PageRequest.of(page, safeSize);

        Role roleEnum = (role != null) ? Role.valueOf(role.toUpperCase()) : null;
        RiskLevel riskEnum = (riskLevel != null) ? RiskLevel.valueOf(riskLevel.toUpperCase()) : null;

        return userRepository.findFiltered(roleEnum, locked, riskEnum, pageable)
                .map(AdminUserDto::fromUser);
    }

    /** Unlock a user account: set locked=false and failedAttempts=0. */
    public void unlockUser(Long userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + userId));
        user.setLocked(false);
        user.setFailedAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);
    }

    /** List login logs with optional filters and pagination, newest first. */
    public Page<AdminLogDto> listLogs(String email, Boolean success,
                                       LocalDateTime from, LocalDateTime to,
                                       int page, int size) {
        int safeSize = Math.min(size, 50);
        Pageable pageable = PageRequest.of(page, safeSize);
        return loginLogRepository.findFiltered(email, success, from, to, pageable)
                .map(AdminLogDto::fromLog);
    }

    /** List alerts with optional status filter, newest first. */
    public Page<AlertDto> listAlerts(String status, int page, int size) {
        int safeSize = Math.min(size, 50);
        Pageable pageable = PageRequest.of(page, safeSize);
        AlertStatus statusEnum = (status != null) ? AlertStatus.valueOf(status.toUpperCase()) : null;
        return alertRepository.findFiltered(statusEnum, pageable)
                .map(AlertDto::fromAlert);
    }

    /** Resolve an alert. If already resolved, throw 409 Conflict. */
    public void resolveAlert(Long alertId) {
        Alert alert = alertRepository.findById(alertId)
                .orElseThrow(() -> new ResourceNotFoundException("Alert not found with id: " + alertId));
        if (alert.getStatus() == AlertStatus.RESOLVED) {
            throw new ConflictException("Alert is already resolved");
        }
        alert.setStatus(AlertStatus.RESOLVED);
        alertRepository.save(alert);
    }

    /**
     * Generate a security summary report for the given number of hours.
     * This is rule-based analysis. It could be upgraded to use an AI model later.
     */
    public SummaryDto generateSummary(int hours) {
        if (hours < 1 || hours > 168) {
            throw new BadRequestException("Hours must be between 1 and 168");
        }

        LocalDateTime since = LocalDateTime.now().minusHours(hours);
        SummaryDto summary = new SummaryDto();
        summary.setPeriodHours(hours);

        // Gather counts
        long total = loginLogRepository.countSince(since);
        long failed = loginLogRepository.countFailedSinceAll(since);
        long successful = loginLogRepository.countSuccessSince(since);
        long locked = userRepository.countByLockedTrue();
        long openAlerts = alertRepository.countByStatus(AlertStatus.OPEN);

        summary.setTotalAttempts(total);
        summary.setFailedAttempts(failed);
        summary.setSuccessfulLogins(successful);
        summary.setLockedAccounts(locked);
        summary.setOpenAlerts(openAlerts);

        // Top 5 failing IPs
        Pageable top5 = PageRequest.of(0, 5);
        List<Object[]> topIps = loginLogRepository.findTopFailingIps(since, top5);
        List<Map<String, Object>> topFailingIps = new ArrayList<>();
        for (Object[] row : topIps) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("ip", row[0]);
            entry.put("failedCount", row[1]);
            topFailingIps.add(entry);
        }
        summary.setTopFailingIps(topFailingIps);

        // High risk users
        List<User> highRiskUsers = userRepository.findByRiskLevel(RiskLevel.HIGH);
        summary.setHighRiskUsers(highRiskUsers.stream().map(User::getEmail).toList());

        // Build the readable summary text
        StringBuilder sb = new StringBuilder();
        sb.append("In the last ").append(hours).append(" hours there were ")
                .append(total).append(" login attempts, ")
                .append(failed).append(" of them failed. ");
        sb.append(locked).append(" account(s) are locked. ");

        if (!topFailingIps.isEmpty()) {
            Map<String, Object> topIp = topFailingIps.get(0);
            sb.append("The most suspicious IP was ").append(topIp.get("ip"))
                    .append(" with ").append(topIp.get("failedCount")).append(" failed attempts. ");
        }
        sb.append(openAlerts).append(" alert(s) are still open.");
        summary.setSummaryText(sb.toString());

        // Build recommendations with simple if statements
        List<String> recommendations = new ArrayList<>();
        long bruteForceAlerts = alertRepository.countByRuleCodeAndStatusSince("BRUTE_FORCE",
                AlertStatus.OPEN, since);
        long suspiciousIpAlerts = alertRepository.countByRuleCodeAndStatusSince("SUSPICIOUS_IP",
                AlertStatus.OPEN, since);

        if (bruteForceAlerts > 0) {
            recommendations.add("Ask the affected users to change their passwords.");
        }
        if (suspiciousIpAlerts > 0) {
            recommendations.add("Consider blocking the flagged IP at the network level.");
        }
        if (locked > 0) {
            recommendations.add("Review locked accounts and unlock them if appropriate.");
        }
        if (openAlerts == 0 && locked == 0) {
            recommendations.add("No action needed. The system looks healthy.");
        }
        summary.setRecommendations(recommendations);

        return summary;
    }

    /**
     * Export login logs as CSV. Returns a string with CSV content.
     * Protects against CSV injection by prefixing dangerous characters with a single quote.
     */
    public String exportLogsCsv(String email, Boolean success,
                                 LocalDateTime from, LocalDateTime to) {
        Pageable limit500 = PageRequest.of(0, 500);
        List<LoginLog> logs = loginLogRepository.findFilteredList(email, success, from, to, limit500);

        StringBuilder csv = new StringBuilder();
        csv.append("ID,UserEmail,IpAddress,Success,Reason,AttemptTime\n");

        for (LoginLog log : logs) {
            csv.append(log.getId()).append(",");
            csv.append(sanitizeCsvCell(log.getUserEmail())).append(",");
            csv.append(sanitizeCsvCell(log.getIpAddress())).append(",");
            csv.append(log.isSuccess()).append(",");
            csv.append(sanitizeCsvCell(log.getReason())).append(",");
            csv.append(log.getAttemptTime()).append("\n");
        }

        return csv.toString();
    }

    /**
     * CSV injection protection: if a cell starts with =, +, -, or @,
     * prefix it with a single quote so spreadsheet apps don't execute it as a formula.
     */
    private String sanitizeCsvCell(String value) {
        if (value == null) return "";
        if (value.startsWith("=") || value.startsWith("+")
                || value.startsWith("-") || value.startsWith("@")) {
            return "'" + value;
        }
        return value;
    }
}
