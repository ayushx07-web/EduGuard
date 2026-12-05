package com.eduguard.admin;

import lombok.Data;

/**
 * DTO for returning login log entries in the admin view.
 * Includes the email and log ID for admin context.
 */
@Data
public class AdminLogDto {
    private Long id;
    private String userEmail;
    private String ipAddress;
    private boolean success;
    private String reason;
    private String attemptTime;

    public static AdminLogDto fromLog(com.eduguard.log.LoginLog log) {
        AdminLogDto dto = new AdminLogDto();
        dto.setId(log.getId());
        dto.setUserEmail(log.getUserEmail());
        dto.setIpAddress(log.getIpAddress());
        dto.setSuccess(log.isSuccess());
        dto.setReason(log.getReason());
        dto.setAttemptTime(log.getAttemptTime() != null ? log.getAttemptTime().toString() : null);
        return dto;
    }
}
