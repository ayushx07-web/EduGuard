package com.eduguard.alert;

import lombok.Data;

/**
 * DTO for returning alert data to admin users.
 * Shows the rule that triggered, the message, and the current status.
 */
@Data
public class AlertDto {
    private Long id;
    private String userEmail;
    private String ipAddress;
    private String ruleCode;
    private String message;
    private String status;
    private String createdAt;

    public static AlertDto fromAlert(Alert alert) {
        AlertDto dto = new AlertDto();
        dto.setId(alert.getId());
        dto.setUserEmail(alert.getUserEmail());
        dto.setIpAddress(alert.getIpAddress());
        dto.setRuleCode(alert.getRuleCode());
        dto.setMessage(alert.getMessage());
        dto.setStatus(alert.getStatus().name());
        dto.setCreatedAt(alert.getCreatedAt() != null ? alert.getCreatedAt().toString() : null);
        return dto;
    }
}
