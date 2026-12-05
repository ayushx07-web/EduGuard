package com.eduguard.admin;

import lombok.Data;

import java.util.List;
import java.util.Map;

/**
 * DTO for the admin security summary report.
 * Contains counts, top failing IPs, high risk users, a readable summary, and recommendations.
 * This is rule-based analysis. It could be upgraded to use an AI model later.
 */
@Data
public class SummaryDto {
    private int periodHours;
    private long totalAttempts;
    private long failedAttempts;
    private long successfulLogins;
    private long lockedAccounts;
    private long openAlerts;
    private List<Map<String, Object>> topFailingIps;
    private List<String> highRiskUsers;
    private String summaryText;
    private List<String> recommendations;
}
