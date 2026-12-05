package com.eduguard.user;

import lombok.Data;

/**
 * DTO returned by GET /api/auth/me — includes the user's profile and risk level.
 * passwordHash is NEVER included.
 */
@Data
public class UserProfileDto {
    private Long id;
    private String fullName;
    private String email;
    private String role;
    private String riskLevel;
    private String lastLoginAt;
    private String lastLoginIp;
    private String createdAt;

    public static UserProfileDto fromUser(User user) {
        UserProfileDto dto = new UserProfileDto();
        dto.setId(user.getId());
        dto.setFullName(user.getFullName());
        dto.setEmail(user.getEmail());
        dto.setRole(user.getRole().name());
        dto.setRiskLevel(user.getRiskLevel().name());
        dto.setLastLoginAt(user.getLastLoginAt() != null ? user.getLastLoginAt().toString() : null);
        dto.setLastLoginIp(user.getLastLoginIp());
        dto.setCreatedAt(user.getCreatedAt() != null ? user.getCreatedAt().toString() : null);
        return dto;
    }
}
