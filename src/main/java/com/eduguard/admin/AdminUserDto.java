package com.eduguard.admin;

import lombok.Data;

import java.time.LocalDateTime;

/**
 * DTO for the admin user list. Shows key security-relevant fields
 * without exposing passwordHash.
 */
@Data
public class AdminUserDto {
    private Long id;
    private String email;
    private String fullName;
    private String role;
    private boolean locked;
    private String riskLevel;
    private String lastLoginAt;

    public static AdminUserDto fromUser(com.eduguard.user.User user) {
        AdminUserDto dto = new AdminUserDto();
        dto.setId(user.getId());
        dto.setEmail(user.getEmail());
        dto.setFullName(user.getFullName());
        dto.setRole(user.getRole().name());
        dto.setLocked(user.isLocked());
        dto.setRiskLevel(user.getRiskLevel().name());
        dto.setLastLoginAt(user.getLastLoginAt() != null ? user.getLastLoginAt().toString() : null);
        return dto;
    }
}
