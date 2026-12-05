package com.eduguard.log;

import lombok.Data;

/**
 * DTO for returning login log entries to the user.
 * Shows when, from where, and whether a login attempt succeeded.
 */
@Data
public class LoginLogDto {
    private String attemptTime;
    private String ipAddress;
    private boolean success;
    private String reason;

    public static LoginLogDto fromLog(LoginLog log) {
        LoginLogDto dto = new LoginLogDto();
        dto.setAttemptTime(log.getAttemptTime() != null ? log.getAttemptTime().toString() : null);
        dto.setIpAddress(log.getIpAddress());
        dto.setSuccess(log.isSuccess());
        dto.setReason(log.getReason());
        return dto;
    }
}
